package common

// The hub alone emits GetCancel, and only to the original node that opted
// in with hello.State. Older nodes ignore the optional get.State budget.
const (
	GetCancelCapability = "get-cancel-v1"
	GetCancel           = "get_cancel"
	GetBudgetPrefix     = "get-budget-v1:"
)
