using Neo.SmartContract.Framework;
using Neo.SmartContract.Framework.Attributes;
using Neo.SmartContract.Framework.Services;
using System.ComponentModel;

namespace Example
{
    /// <summary>A minimal NEP-17 token for the n3-conform gate. Not audited; do not deploy it with real value.</summary>
    [DisplayName("NccsToken")]
    [ContractSourceCode("https://github.com/apeirs/n3-conform/blob/main/examples/nccs/NccsToken.cs")]
    [SupportedStandards(NepStandard.Nep17)]
    [ContractPermission(Permission.Any, "onNEP17Payment")]
    public class NccsToken : Nep17Token
    {
        public override string Symbol { [Safe] get => "NCS"; }
        public override byte Decimals { [Safe] get => 2; }

        // Nep17Token supplies totalSupply, balanceOf, transfer and the Transfer event.
        public static void _deploy(object data, bool update)
        {
            if (update) return;
            UInt160 owner = data is null ? Runtime.Transaction.Sender : (UInt160)data;  // the deployer unless data names one
            ExecutionEngine.Assert(owner.IsValid && !owner.IsZero, "owner must be a valid address");
            Mint(owner, 1_000_000_00);
        }
    }
}
