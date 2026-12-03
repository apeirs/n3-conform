package neogotoken_test

// Deploys the compiled NeoGoToken.nef on an in-memory NeoGo chain (neotest) and moves funds.
// Run after `neo-go contract compile`, from this directory: go test ./...

import (
	"testing"

	"github.com/nspcc-dev/neo-go/pkg/neotest"
	"github.com/nspcc-dev/neo-go/pkg/neotest/chain"
)

const supply = 1_000_000_00

func TestDeployAndTransfer(t *testing.T) {
	bc, owner := chain.NewSingle(t)
	e := neotest.NewExecutor(t, bc, owner, owner)
	c := neotest.ReadNEF(t, owner.ScriptHash(), "NeoGoToken.nef", "NeoGoToken.manifest.json")
	e.DeployContract(t, c, nil)
	token := e.CommitteeInvoker(c.Hash)

	receiver := e.NewAccount(t)
	to := receiver.ScriptHash()
	token.Invoke(t, supply, "balanceOf", owner.ScriptHash())
	token.Invoke(t, true, "transfer", owner.ScriptHash(), to, 1000, nil)
	token.Invoke(t, supply-1000, "balanceOf", owner.ScriptHash())
	token.Invoke(t, 1000, "balanceOf", to)
	token.Invoke(t, false, "transfer", to, owner.ScriptHash(), 1, nil) // not signed by the receiver
	token.Invoke(t, false, "transfer", owner.ScriptHash(), to, supply, nil) // more than the balance
	token.Invoke(t, supply, "totalSupply")
}
