"""Deploy the example token on a neo-go test node and move funds (needs neo-mamba[sctesting]).

Run after `nccs NccsToken.csproj -o .`, from this directory: python test_deploy.py
"""

import asyncio
import unittest

from neo3.core import types
from neo3.sctesting import SmartContractTestCase

SUPPLY = 1_000_000_00


class DeployAndTransfer(SmartContractTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        asyncio.run(cls.deploy_token())

    @classmethod
    async def deploy_token(cls) -> None:
        cls.genesis = cls.node.wallet.account_get_by_label("committee")
        cls.contract_hash, _ = await cls.deploy("./NccsToken.nef", cls.genesis)

    async def balance(self, account: types.UInt160) -> int:
        result, _ = await self.call("balanceOf", [account], return_type=int)
        return result

    async def test_deploy_and_transfer(self) -> None:
        source, destination = self.genesis.script_hash, types.UInt160(b"\x01" * 20)
        self.assertEqual(SUPPLY, await self.balance(source))
        ok, _ = await self.transfer(self.contract_hash, source, destination, 1000, 2, self.genesis)
        self.assertTrue(ok)
        self.assertEqual(SUPPLY - 1000 * 10**2, await self.balance(source))
        self.assertEqual(1000 * 10**2, await self.balance(destination))


if __name__ == "__main__":
    unittest.main()
