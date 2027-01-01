// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// This file is part of go-algorand
//
// go-algorand is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// go-algorand is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with go-algorand.  If not, see <https://www.gnu.org/licenses/>.

package prefetcher

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/algorand/avm-abi/apps"

	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/transactions"
	"github.com/algorand/go-algorand/ledger/ledgercore"
	"github.com/algorand/go-algorand/logging"
	"github.com/algorand/go-algorand/protocol"
	"github.com/algorand/go-algorand/util"
)

// asyncAccountLoadingThreadCount controls how many go routines would be used
// to load the account data before the Eval() start processing individual
// transaction group.
var asyncAccountLoadingThreadCount = min(8, (runtime.NumCPU()+1)/2)

// Ledger is a ledger interfaces for prefetcher.
type Ledger interface {
	LookupWithoutRewards(basics.Round, basics.Address) (ledgercore.AccountData, basics.Round, error)
	LookupAsset(basics.Round, basics.Address, basics.AssetIndex) (ledgercore.AssetResource, error)
	LookupApplication(basics.Round, basics.Address, basics.AppIndex) (ledgercore.AppResource, error)
	GetCreatorForRound(basics.Round, basics.CreatableIndex, basics.CreatableType) (basics.Address, bool, error)
	LookupKv(basics.Round, string) ([]byte, error)
}

// LoadedAccountDataEntry describes a loaded account.
type LoadedAccountDataEntry struct {
	Address *basics.Address
	Data    *ledgercore.AccountData
}

// LoadedResourceEntry describes a loaded resource.
type LoadedResourceEntry struct {
	// Resource is the loaded Resource entry. unless address is nil, Resource would always contain a valid ledgercore.AccountResource pointer.
	Resource *ledgercore.AccountResource
	// Address might be empty if the resource does not exist. In that case creatableIndex and creatableType would still be valid while resource would be nil.
	Address        *basics.Address
	CreatableIndex basics.CreatableIndex
	CreatableType  basics.CreatableType
}

// LoadedKVEntry describes a loaded kv.
type LoadedKVEntry struct {
	Key   string
	Value []byte
}

// LoadedTransactionGroup is a helper struct to allow asynchronous loading of the account data needed by the transaction groups
type LoadedTransactionGroup struct {
	// the transaction group
	TxnGroup []transactions.SignedTxnWithAD

	// Accounts is a list of all the Account balance records for the transaction group.
	Accounts []LoadedAccountDataEntry

	// Resources is the list of all Resources (apps/assets/hodling/locals) for the transaction group.
	Resources []LoadedResourceEntry

	// KVs is the list of all kvs for the transaction group
	KVs []LoadedKVEntry

	// Err indicates whether any of the balances in this structure have failed to load. In case of an error, at least
	// one of the entries in the balances would be uninitialized.
	Err error
}

// paysetPrefetcher used to prefetch accounts balances and resources before the evaluator is called.
type paysetPrefetcher struct {
	ledger          Ledger
	rnd             basics.Round
	txnGroups       [][]transactions.SignedTxnWithAD
	feeSinkAddr     basics.Address
	consensusParams config.ConsensusParams
	outChan         chan LoadedTransactionGroup
}

// BlockReferences loads the resources for the provided transaction group list. It also
// loads the feeSink account and adds it to the first returned transaction
// group.  The order of the transaction groups returned by the channel is
// identical to the one in the input array.
func BlockReferences(ctx context.Context, l Ledger, rnd basics.Round, txnGroups [][]transactions.SignedTxnWithAD, feeSinkAddr basics.Address, consensusParams config.ConsensusParams) <-chan LoadedTransactionGroup {
	prefetcher := &paysetPrefetcher{
		ledger:          l,
		rnd:             rnd,
		txnGroups:       txnGroups,
		feeSinkAddr:     feeSinkAddr,
		consensusParams: consensusParams,
		outChan:         make(chan LoadedTransactionGroup, len(txnGroups)),
	}

	go prefetcher.prefetch(ctx)
	return prefetcher.outChan
}

// groupTask helps to organize the account loading for each transaction group.
type groupTask struct {
	// incompleteCount is the number of resources+balances still pending and need to be loaded
	// it is used to synchronize the readiness of the group task.
	incompleteCount atomic.Int64
	// the group task index - aligns with the index of the transaction group in the
	// provided groups slice.
	groupTaskIndex atomic.Int64

	// balances contains the loaded balances each transaction group have
	balances []LoadedAccountDataEntry
	// balancesCount is the number of balances that need to be loaded for this transaction group
	balancesCount int

	// resources contains the loaded resources each of the transaction groups have
	resources []LoadedResourceEntry
	// resourcesCount is the number of resources that need to be loaded for this transaction group
	resourcesCount int

	// kvs contains the loaded resources each of the transaction groups have
	kvs []LoadedKVEntry
	// kvCount is the number of kvs that need to be loaded for this transaction group
	kvCount int

	// error while processing this group task
	err error
}

// preloaderTask manage the loading of a single element, whether account, creatable, or kv
type preloaderTask struct {
	// account address to fetch
	address *basics.Address
	// resource id
	creatableIndex basics.CreatableIndex
	// resource type
	creatableType basics.CreatableType

	// key is the kv to fetch, if this is a kv task
	key string

	// the transaction group task to put the loaded data into
	groupTask *groupTask
	// the index at which to place the resource (in groupTask)
	groupTaskIndex int
}

type preloaderTaskQueue util.PagedQueue[*preloaderTask]

func allocPreloaderQueue(count int) *preloaderTaskQueue {
	return (*preloaderTaskQueue)(util.NewPagedQueue[*preloaderTask](count))
}

func (pq *preloaderTaskQueue) append(t *preloaderTask) *preloaderTaskQueue {
	return (*preloaderTaskQueue)((*util.PagedQueue[*preloaderTask])(pq).Append(t))
}

func (pq *preloaderTaskQueue) length() int64 {
	return int64((*util.PagedQueue[*preloaderTask])(pq).Len())
}

func (pq *preloaderTaskQueue) getTaskAtIndex(idx int) (*preloaderTaskQueue, *preloaderTask) {
	page, task := (*util.PagedQueue[*preloaderTask])(pq).Get(idx)
	return (*preloaderTaskQueue)(page), task
}

type groupTaskDone struct {
	groupIdx int64
	err      error
	task     *preloaderTask
}

type accountCreatableKey struct {
	address basics.Address
	cidx    basics.CreatableIndex
}

func (pq *preloaderTaskQueue) addAccountTask(addr *basics.Address, wt *groupTask, accountTasks map[basics.Address]*preloaderTask) *preloaderTaskQueue {
	if addr.IsZero() {
		return pq
	}
	if _, have := accountTasks[*addr]; !have {
		newTask := &preloaderTask{
			address:        addr,
			groupTask:      wt,
			groupTaskIndex: wt.balancesCount,
		}
		wt.balancesCount++
		accountTasks[*addr] = newTask
		pq = pq.append(newTask)
	}
	return pq
}

func (pq *preloaderTaskQueue) addAssetTask(aid basics.AssetIndex, wt *groupTask, resourceTasks map[accountCreatableKey]*preloaderTask) *preloaderTaskQueue {
	return pq.addResourceTask(nil, basics.CreatableIndex(aid), basics.AssetCreatable, wt, resourceTasks)
}

func (pq *preloaderTaskQueue) addHoldingTask(addr basics.Address, aid basics.AssetIndex, wt *groupTask, resourceTasks map[accountCreatableKey]*preloaderTask) *preloaderTaskQueue {
	return pq.addResourceTask(&addr, basics.CreatableIndex(aid), basics.AssetCreatable, wt, resourceTasks)
}

func (pq *preloaderTaskQueue) addAppTask(aid basics.AppIndex, wt *groupTask, resourceTasks map[accountCreatableKey]*preloaderTask) *preloaderTaskQueue {
	return pq.addResourceTask(nil, basics.CreatableIndex(aid), basics.AppCreatable, wt, resourceTasks)
}

func (pq *preloaderTaskQueue) addLocalsTask(addr basics.Address, aid basics.AppIndex, wt *groupTask, resourceTasks map[accountCreatableKey]*preloaderTask) *preloaderTaskQueue {
	return pq.addResourceTask(&addr, basics.CreatableIndex(aid), basics.AppCreatable, wt, resourceTasks)
}

func (pq *preloaderTaskQueue) addResourceTask(addr *basics.Address, cidx basics.CreatableIndex, ctype basics.CreatableType, wt *groupTask, resourceTasks map[accountCreatableKey]*preloaderTask) *preloaderTaskQueue {
	if cidx == 0 {
		return pq
	}
	key := accountCreatableKey{
		cidx: cidx,
	}
	if addr != nil {
		key.address = *addr
	}
	if _, have := resourceTasks[key]; !have {
		newTask := &preloaderTask{
			address:        addr,
			groupTask:      wt,
			groupTaskIndex: wt.resourcesCount,
			creatableIndex: cidx,
			creatableType:  ctype,
		}
		wt.resourcesCount++
		resourceTasks[key] = newTask
		pq = pq.append(newTask)
	}
	return pq
}

func (pq *preloaderTaskQueue) addKvTask(app basics.AppIndex, name []byte, wt *groupTask, kvTasks map[string]*preloaderTask) *preloaderTaskQueue {
	if app == 0 || len(name) == 0 {
		return pq
	}
	key := apps.MakeBoxKey(uint64(app), string(name))
	if _, have := kvTasks[key]; !have {
		newTask := &preloaderTask{
			key:            key,
			groupTask:      wt,
			groupTaskIndex: wt.kvCount,
		}
		wt.kvCount++
		kvTasks[key] = newTask
		pq = pq.append(newTask)
	}
	return pq
}

// emitColdResults sends a cache-less, error-bearing result for every group from index "from"
// onward, so prefetch still delivers one result per group when it aborts before preloading.
func (p *paysetPrefetcher) emitColdResults(from int, err error) int {
	for ; from < len(p.txnGroups); from++ {
		p.outChan <- LoadedTransactionGroup{TxnGroup: p.txnGroups[from], Err: err}
	}
	return from
}

// prefetch would process the input transaction groups by analyzing each of the transaction groups and building
// an execution queue that would allow us to fetch all the dependencies for the input transaction groups in order
// and output these onto a channel.
func (p *paysetPrefetcher) prefetch(ctx context.Context) {
	defer close(p.outChan)

	emitted := 0
	defer func() {
		if r := recover(); r != nil {
			// p.rnd is the lookup round (blk.Round()-1); log p.rnd+1 so this matches the evaluated
			// round in the sibling recover logs.
			logging.Base().Errorf("recovered from panic prefetching resources for round %d: %v", p.rnd+1, r)
			emitted = p.emitColdResults(emitted, fmt.Errorf("panic while prefetching resources for round %d: %v", p.rnd+1, r))
		}
	}()

	accountTasks := make(map[basics.Address]*preloaderTask)
	resourceTasks := make(map[accountCreatableKey]*preloaderTask)
	kvTasks := make(map[string]*preloaderTask)

	txnCount := 0
	for _, group := range p.txnGroups {
		txnCount += len(group)
	}
	tasksQueue := allocPreloaderQueue(4 * txnCount) // 4 is just an approximation

	// totalBalances counts the total number of balances over all the transaction groups
	totalBalances := 0
	totalResources := 0
	totalKVs := 0

	// initialize empty groupTasks for groupsReady
	groupsReady := make([]*groupTask, len(p.txnGroups))
	for i := range groupsReady {
		groupsReady[i] = new(groupTask) // this ensures each allocated groupTask is 64-bit aligned
	}

	// iterate over the transaction groups and add resources that are very likely to be accessed
	queue := tasksQueue

	// Add fee sink to the first group
	if len(p.txnGroups) > 0 {
		// the feeSinkAddr is known to be non-empty
		feeSinkPreloader := &preloaderTask{
			address:        &p.feeSinkAddr,
			groupTask:      groupsReady[0],
			groupTaskIndex: 0,
		}
		groupsReady[0].balancesCount++
		accountTasks[p.feeSinkAddr] = feeSinkPreloader
		queue = queue.append(feeSinkPreloader)
	}
	for i := range p.txnGroups {
		task := groupsReady[i]
		for j := range p.txnGroups[i] {
			stxn := &p.txnGroups[i][j]
			switch stxn.Txn.Type {
			case protocol.PaymentTx:
				queue = queue.addAccountTask(&stxn.Txn.Receiver, task, accountTasks)
				queue = queue.addAccountTask(&stxn.Txn.CloseRemainderTo, task, accountTasks)
			case protocol.AssetConfigTx:
				queue = queue.addAssetTask(stxn.Txn.ConfigAsset, task, resourceTasks)
			case protocol.AssetTransferTx:
				if !stxn.Txn.AssetSender.IsZero() {
					queue = queue.addAssetTask(stxn.Txn.XferAsset, task, resourceTasks)
					queue = queue.addHoldingTask(stxn.Txn.AssetSender, stxn.Txn.XferAsset, task, resourceTasks)
				} else {
					if stxn.Txn.AssetAmount == 0 && (stxn.Txn.AssetReceiver == stxn.Txn.Sender) { // opt in
						queue = queue.addAssetTask(stxn.Txn.XferAsset, task, resourceTasks)
					}
					if stxn.Txn.AssetAmount != 0 { // zero transfer is noop
						queue = queue.addHoldingTask(stxn.Txn.Sender, stxn.Txn.XferAsset, task, resourceTasks)
					}
				}
				if !stxn.Txn.AssetReceiver.IsZero() {
					if stxn.Txn.AssetAmount != 0 || (stxn.Txn.AssetReceiver == stxn.Txn.Sender) {
						// if not zero transfer or opt in then prefetch
						queue = queue.addHoldingTask(stxn.Txn.AssetReceiver, stxn.Txn.XferAsset, task, resourceTasks)
					}
				}
				if !stxn.Txn.AssetCloseTo.IsZero() {
					queue = queue.addHoldingTask(stxn.Txn.AssetCloseTo, stxn.Txn.XferAsset, task, resourceTasks)
				}
			case protocol.AssetFreezeTx:
				if !stxn.Txn.FreezeAccount.IsZero() {
					queue = queue.addAssetTask(stxn.Txn.FreezeAsset, task, resourceTasks)
					queue = queue.addHoldingTask(stxn.Txn.FreezeAccount, stxn.Txn.FreezeAsset, task, resourceTasks)
				}
			case protocol.ApplicationCallTx:
				if stxn.Txn.ApplicationID != 0 {
					// load the global - so that we'll have the program
					queue = queue.addAppTask(stxn.Txn.ApplicationID, task, resourceTasks)
					// load the app's account, which an app call marks if it exists
					appAddr := stxn.Txn.ApplicationID.Address()
					queue = queue.addAccountTask(&appAddr, task, accountTasks)
					// load the local - so that we'll have the local state
					// TODO: this is something we need to decide if we want to enable, since not
					// every application call would use local storage.
					if (stxn.Txn.ApplicationCallTxnFields.OnCompletion == transactions.OptInOC) ||
						(stxn.Txn.ApplicationCallTxnFields.OnCompletion == transactions.CloseOutOC) ||
						(stxn.Txn.ApplicationCallTxnFields.OnCompletion == transactions.ClearStateOC) {
						queue = queue.addLocalsTask(stxn.Txn.Sender, stxn.Txn.ApplicationID, task, resourceTasks)
					}
				}

				// Prefetch ForeignApps since they're likely to be accessed
				for _, appID := range stxn.Txn.ForeignApps {
					queue = queue.addAppTask(appID, task, resourceTasks)
				}

				// Prefetch boxes, they ought to be precise
				for _, br := range stxn.Txn.Boxes {
					if len(br.Name) == 0 {
						continue
					}
					// defense: we don't even know if WellFormed yet.
					if br.Index > uint64(len(stxn.Txn.ForeignApps)) {
						continue
					}
					app := stxn.Txn.ApplicationID
					if br.Index != 0 {
						app = stxn.Txn.ForeignApps[br.Index-1]
					}
					if app != 0 {
						queue = queue.addKvTask(app, br.Name, task, kvTasks)
					}
				}

				// With tx.Access, cross-products are explicit, so we fetch them
				// (and the apps and boxes, as with foreign arrays).  We also
				// fetch the accounts and assets if they are NOT used in
				// cross-products. That implies they are directly needed.
				if len(stxn.Txn.Access) > 0 {
					// Track which accounts and assets appear in cross-products
					accountInCrossProduct := util.MakeSet[basics.Address]()
					assetInCrossProduct := util.MakeSet[basics.AssetIndex]()

					for _, rr := range stxn.Txn.Access {
						if rr.App != 0 {
							queue = queue.addResourceTask(nil, basics.CreatableIndex(rr.App), basics.AppCreatable, task, resourceTasks)
						}
						if !rr.Holding.Empty() {
							addr, asset, err := rr.Holding.Resolve(stxn.Txn.Access, stxn.Txn.Sender)
							if err == nil {
								queue = queue.addHoldingTask(addr, asset, task, resourceTasks)
								accountInCrossProduct.Add(addr)
								assetInCrossProduct.Add(asset)
							}
						}
						if !rr.Locals.Empty() {
							addr, app, err := rr.Locals.Resolve(stxn.Txn.Access, stxn.Txn.Sender, stxn.Txn.ApplicationID)
							if err == nil {
								queue = queue.addLocalsTask(addr, app, task, resourceTasks)
								accountInCrossProduct.Add(addr)
							}
						}
						if !rr.Box.Empty() {
							app, name, err := rr.Box.Resolve(stxn.Txn.Access)
							if err == nil {
								if app == 0 {
									app = stxn.Txn.ApplicationID
								}
								queue = queue.addKvTask(app, []byte(name), task, kvTasks)
							}
						}
					}

					// Presumably, accounts and assets that don't appear in
					// cross-products are present to be directly accessed.
					for _, rr := range stxn.Txn.Access {
						if !rr.Address.IsZero() && !accountInCrossProduct.Contains(rr.Address) {
							queue = queue.addAccountTask(&rr.Address, task, accountTasks)
						}
						if rr.Asset != 0 && !assetInCrossProduct.Contains(rr.Asset) {
							queue = queue.addAssetTask(rr.Asset, task, resourceTasks)
						}
					}
				}

			case protocol.StateProofTx:
			case protocol.KeyRegistrationTx: // No extra accounts besides the sender
			case protocol.HeartbeatTx:
				if stxn.Txn.HeartbeatTxnFields != nil {
					queue = queue.addAccountTask(&stxn.Txn.HbAddress, task, accountTasks)
				}
			}

			if !stxn.Txn.Sender.IsZero() {
				queue = queue.addAccountTask(&stxn.Txn.Sender, task, accountTasks)
			}
			// Rekey copies the new authorizer's Mark, and checking a rekeyed
			// sender may consult its authorizer's Mark.
			queue = queue.addAccountTask(&stxn.Txn.RekeyTo, task, accountTasks)
			queue = queue.addAccountTask(&stxn.AuthAddr, task, accountTasks)
		}
		totalBalances += task.balancesCount
		totalResources += task.resourcesCount
		totalKVs += task.kvCount
	}

	tasksCount := queue.length()

	// update all the groups task :
	// allocate the correct number of balances, as well as
	// enough space on the "done" channel.
	allBalances := make([]LoadedAccountDataEntry, totalBalances)
	allResources := make([]LoadedResourceEntry, totalResources)
	allKVs := make([]LoadedKVEntry, totalKVs)
	usedBalances := 0
	usedResources := 0
	usedKVs := 0

	// groupDoneCh is used to communicate the completion signal for a single
	// resource/address load between the go-routines and the main output channel
	// writer loop. The various go-routines would write to the channel the index
	// of the task that is complete and ready to be sent.
	groupDoneCh := make(chan groupTaskDone, len(groupsReady))
	const dependencyFreeGroup = -int64(^uint64(0)/2) - 1
	for grpIdx := range groupsReady {
		gr := groupsReady[grpIdx]
		gr.groupTaskIndex.Store(int64(grpIdx))
		gr.incompleteCount.Store(int64(gr.balancesCount + gr.resourcesCount + gr.kvCount))
		gr.balances = allBalances[usedBalances : usedBalances+gr.balancesCount]
		usedBalances += gr.balancesCount
		gr.resources = allResources[usedResources : usedResources+gr.resourcesCount]
		usedResources += gr.resourcesCount
		gr.kvs = allKVs[usedKVs : usedKVs+gr.kvCount]
		usedKVs += gr.kvCount
		if gr.incompleteCount.Load() == 0 {
			gr.incompleteCount.Store(dependencyFreeGroup)
		}
	}

	var taskIdx atomic.Int64
	taskIdx.Store(-1)
	var wg sync.WaitGroup
	// The close of outChan tells the reader that p.ledger is no longer in use: stop handing out
	// tasks and wait for the lookups that asyncPrefetchRoutine still has in flight. A routine
	// cannot block on groupDoneCh, which has room for the one send of each group.
	defer func() {
		taskIdx.Store(tasksCount)
		wg.Wait()
	}()
	// create a few go-routines to asynchronously perform prefetches, no more than there are
	// tasks: an empty block starts none and has nothing to wait for.
	for range min(int64(asyncAccountLoadingThreadCount), tasksCount) {
		wg.Go(func() { p.asyncPrefetchRoutine(tasksQueue, &taskIdx, groupDoneCh) })
	}

	// iterate on the transaction groups tasks. This array retains the original order.
	completed := make(map[int64]bool)
	for i := int64(0); i < int64(len(p.txnGroups)); {
	wait:
		incompleteCount := groupsReady[i].incompleteCount.Load()
		if incompleteCount > 0 || (incompleteCount != dependencyFreeGroup && !completed[i]) {
			select {
			case done := <-groupDoneCh:
				if done.err != nil {
					var e error
					if done.task.key != "" {
						e = fmt.Errorf("prefetch failed for groupIdx %d, kv: %x, cause: %w",
							done.groupIdx, done.task.key, done.err)
					} else {
						e = fmt.Errorf("prefetch failed for groupIdx %d, address: %s, creatableIndex %d, creatableType %d, cause: %w",
							done.groupIdx, done.task.address, done.task.creatableIndex, done.task.creatableType, done.err)
					}
					groupsReady[done.groupIdx].err = e
				}
				if done.groupIdx > i {
					// mark future txngroup as ready.
					completed[done.groupIdx] = true
					goto wait
				} else if done.groupIdx < i {
					// it was already processed.
					goto wait
				}
			case <-ctx.Done():
				return
			}
		}

		for next := i; next < int64(len(p.txnGroups)); next++ {
			if !completed[next] {
				if next > i {
					i = next
					goto wait
				}
				// next == i
			}

			delete(completed, next)

			// write the result to the output channel.
			// this write will not block since we preallocated enough space on the channel.
			p.outChan <- LoadedTransactionGroup{
				Err:       groupsReady[next].err,
				TxnGroup:  p.txnGroups[next],
				Accounts:  groupsReady[next].balances,
				Resources: groupsReady[next].resources,
				KVs:       groupsReady[next].kvs,
			}
			emitted++
		}
		// if we get to this point, it means that we have no more groups to process.
		break
	}
}

func (gt *groupTask) markCompletionAcct(idx int, br LoadedAccountDataEntry, groupDoneCh chan groupTaskDone) {
	gt.balances[idx] = br
	if gt.incompleteCount.Add(-1) == 0 {
		groupDoneCh <- groupTaskDone{groupIdx: gt.groupTaskIndex.Load()}
	}
}

func (gt *groupTask) markCompletionResource(idx int, res LoadedResourceEntry, groupDoneCh chan groupTaskDone) {
	gt.resources[idx] = res
	if gt.incompleteCount.Add(-1) == 0 {
		groupDoneCh <- groupTaskDone{groupIdx: gt.groupTaskIndex.Load()}
	}
}

func (gt *groupTask) markCompletionKv(idx int, kv LoadedKVEntry, groupDoneCh chan groupTaskDone) {
	gt.kvs[idx] = kv
	if gt.incompleteCount.Add(-1) == 0 {
		groupDoneCh <- groupTaskDone{groupIdx: gt.groupTaskIndex.Load()}
	}
}

func (gt *groupTask) markCompletionError(err error, task *preloaderTask, groupDoneCh chan groupTaskDone) {
	for {
		curVal := gt.incompleteCount.Load()
		if curVal <= 0 {
			return
		}
		if gt.incompleteCount.CompareAndSwap(curVal, 0) {
			groupDoneCh <- groupTaskDone{
				groupIdx: gt.groupTaskIndex.Load(),
				err:      err,
				task:     task,
			}
			return
		}
	}
}

func (p *paysetPrefetcher) asyncPrefetchRoutine(queue *preloaderTaskQueue, taskIdx *atomic.Int64, groupDoneCh chan groupTaskDone) {
	var task *preloaderTask
	for {
		nextTaskIdx := taskIdx.Add(1)
		queue, task = queue.getTaskAtIndex(int(nextTaskIdx))
		if task == nil {
			// no more tasks.
			return
		}
		if task.key != "" {
			value, err := p.ledger.LookupKv(p.rnd, task.key)
			if err != nil {
				// notify the channel of the error.
				task.groupTask.markCompletionError(err, task, groupDoneCh)
				continue
			}
			br := LoadedKVEntry{
				Key:   task.key,
				Value: value,
			}
			task.groupTask.markCompletionKv(task.groupTaskIndex, br, groupDoneCh)
			continue
		}
		if task.creatableIndex == 0 {
			// lookup the account data directly from the ledger.
			acctData, _, err := p.ledger.LookupWithoutRewards(p.rnd, *task.address)
			if err != nil {
				// notify the channel of the error.
				task.groupTask.markCompletionError(err, task, groupDoneCh)
				continue
			}
			br := LoadedAccountDataEntry{
				Address: task.address,
				Data:    &acctData,
			}
			task.groupTask.markCompletionAcct(task.groupTaskIndex, br, groupDoneCh)
			continue
		}
		if task.address == nil {
			// start off by figuring out the creator in case it's a global resource.
			creator, ok, err := p.ledger.GetCreatorForRound(p.rnd, task.creatableIndex, task.creatableType)
			if err != nil {
				// there was an error loading that entry.
				task.groupTask.markCompletionError(err, task, groupDoneCh)
				continue
			}
			if !ok {
				re := LoadedResourceEntry{
					CreatableIndex: task.creatableIndex,
					CreatableType:  task.creatableType,
				}
				task.groupTask.markCompletionResource(task.groupTaskIndex, re, groupDoneCh)
				continue
			}
			task.address = &creator
		}
		var resource ledgercore.AccountResource
		if task.creatableType == basics.AppCreatable {
			appResource, err := p.ledger.LookupApplication(p.rnd, *task.address, basics.AppIndex(task.creatableIndex))
			if err != nil {
				// notify the channel of the error.
				task.groupTask.markCompletionError(err, task, groupDoneCh)
				continue
			}
			resource.AppParams = appResource.AppParams
			resource.AppLocalState = appResource.AppLocalState
		} else {
			var assetResource ledgercore.AssetResource
			assetResource, err := p.ledger.LookupAsset(p.rnd, *task.address, basics.AssetIndex(task.creatableIndex))
			if err != nil {
				// notify the channel of the error.
				task.groupTask.markCompletionError(err, task, groupDoneCh)
				continue
			}
			resource.AssetParams = assetResource.AssetParams
			resource.AssetHolding = assetResource.AssetHolding
		}
		re := LoadedResourceEntry{
			Resource:       &resource,
			Address:        task.address,
			CreatableIndex: task.creatableIndex,
			CreatableType:  task.creatableType,
		}
		// update the group task with the new acquired balance.
		task.groupTask.markCompletionResource(task.groupTaskIndex, re, groupDoneCh)
	}
}
