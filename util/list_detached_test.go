package util

import "testing"

func TestListDetachedNodeNoPanic(t *testing.T) {
	l := NewList[int]()
	n := l.PushFront(42)
	l.Remove(n)
	// Removing an already-removed node or moving a detached node must not panic.
	l.Remove(n)
	l.MoveToFront(&ListNode[int]{Value: 99})
}
