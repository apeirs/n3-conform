// Package neogotoken is a minimal NEP-17 token for the n3-conform gate. Not audited; do not deploy it with real value.
//
// Compile it with NeoGo 0.124.0 and check the output:
//
//	neo-go contract compile -i . -c neogo_token.yml -o NeoGoToken.nef -m NeoGoToken.manifest.json
//	n3-conform check --nef NeoGoToken.nef --manifest NeoGoToken.manifest.json --strict
package neogotoken

import (
	"github.com/nspcc-dev/neo-go/pkg/interop"
	"github.com/nspcc-dev/neo-go/pkg/interop/contract"
	"github.com/nspcc-dev/neo-go/pkg/interop/native/management"
	"github.com/nspcc-dev/neo-go/pkg/interop/runtime"
	"github.com/nspcc-dev/neo-go/pkg/interop/storage"
)

const (
	supply         = 1_000_000_00
	totalSupplyKey = "s"
	balancePrefix  = "b"
)

func _deploy(data any, isUpdate bool) {
	if isUpdate {
		return
	}
	owner := runtime.GetScriptContainer().Sender // the deployer gets the whole supply
	ctx := storage.GetContext()
	storage.Put(ctx, totalSupplyKey, supply)
	storage.Put(ctx, balanceKey(owner), supply)
	runtime.Notify("Transfer", interop.Hash160(nil), owner, supply)
}

// Symbol returns the token symbol.
func Symbol() string {
	return "NGO"
}

// Decimals returns the token decimals.
func Decimals() int {
	return 2
}

// TotalSupply returns the token total supply.
func TotalSupply() int {
	return storage.Get(storage.GetReadOnlyContext(), totalSupplyKey).(int)
}

// BalanceOf returns the balance of account.
func BalanceOf(account interop.Hash160) int {
	if len(account) != interop.Hash160Len {
		panic("account must be a 20-byte address")
	}
	return balance(storage.GetReadOnlyContext(), account)
}

// Transfer moves amount from one account to another; it returns false if from has not signed or has too little.
func Transfer(from, to interop.Hash160, amount int, data any) bool {
	if len(from) != interop.Hash160Len || len(to) != interop.Hash160Len {
		panic("from and to must be 20-byte addresses")
	}
	if amount < 0 {
		panic("amount must not be negative")
	}
	ctx := storage.GetContext()
	fromBalance := balance(ctx, from)
	if fromBalance < amount || !runtime.CheckWitness(from) {
		return false
	}
	if !from.Equals(to) && amount != 0 {
		storage.Put(ctx, balanceKey(from), fromBalance-amount)
		storage.Put(ctx, balanceKey(to), balance(ctx, to)+amount)
	}
	runtime.Notify("Transfer", from, to, amount)
	if management.GetContract(to) != nil {
		contract.Call(to, "onNEP17Payment", contract.All, from, amount, data)
	}
	return true
}

func balanceKey(account interop.Hash160) []byte {
	return append([]byte(balancePrefix), account...)
}

func balance(ctx storage.Context, account interop.Hash160) int {
	v := storage.Get(ctx, balanceKey(account))
	if v == nil {
		return 0
	}
	return v.(int)
}
