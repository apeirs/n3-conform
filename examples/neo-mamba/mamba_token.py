"""A minimal NEP-17 token written for the neo-mamba compiler (neo3.compiler, on neo-mamba master;
not yet in a PyPI release).

Compile and check it in one step with `python gate.py mamba_token.py`.
"""

from typing import Any, Optional

from neo3.sc.compiletime import ContractManifest, Permission, event, public
from neo3.sc.contracts.management import ContractManagement
from neo3.sc.runtime import check_witness, get_script_container
from neo3.sc.storage import get_int, put_int
from neo3.sc.types import UInt160
from neo3.sc.utils import abort, call_contract

ContractManifest(
    name="MambaToken",
    supported_standards=["NEP-17"],
    permissions=[
        Permission(contract="*", methods=["onNEP17Payment"]),
        # getContract is safe, so NeoVM does not need this entry; the neo-mamba compiler asks for it
        Permission(contract="0xfffdc93764dbaddd97c48f252a53ea4643faa3fd", methods=["getContract"]),
    ],
)

SUPPLY = 10_000_000_000_000_000


@event(name="Transfer", rename=[("from_", "from")])
def on_transfer(from_: Optional[UInt160], to: Optional[UInt160], amount: int) -> None:
    pass


@public(safe=True)
def symbol() -> str:
    return "MAMBA"


@public(safe=True)
def decimals() -> int:
    return 8


@public(name="totalSupply", safe=True)
def total_supply() -> int:
    return SUPPLY


@public(name="balanceOf", safe=True)
def balance_of(account: UInt160) -> int:
    if len(account) != 20:
        abort("invalid account")
    return get_int(account.to_array())


@public
def transfer(from_: UInt160, to: UInt160, amount: int, data: Any) -> bool:
    if len(from_) != 20 or len(to) != 20:
        abort("invalid account")
    if amount < 0:
        abort("amount must not be negative")
    if not check_witness(from_):
        return False
    balance = get_int(from_.to_array())
    if balance < amount:
        return False
    if from_ != to and amount != 0:
        put_int(from_.to_array(), balance - amount)
        put_int(to.to_array(), get_int(to.to_array()) + amount)
    on_transfer(from_, to, amount)
    if ContractManagement.get_contract(to) is not None:
        call_contract(to, "onNEP17Payment", [from_, amount, data])
    return True


@public
def _deploy(data: Any, update: bool) -> None:
    if update:
        return
    owner = get_script_container().sender  # the deployer gets the whole supply
    put_int(owner.to_array(), SUPPLY)
    on_transfer(None, owner, SUPPLY)
