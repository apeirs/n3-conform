package example;

import io.neow3j.devpack.Contract;
import io.neow3j.devpack.Hash160;
import io.neow3j.devpack.Runtime;
import io.neow3j.devpack.Storage;
import io.neow3j.devpack.StorageMap;
import io.neow3j.devpack.annotations.ContractSourceCode;
import io.neow3j.devpack.annotations.DisplayName;
import io.neow3j.devpack.annotations.EventParameterNames;
import io.neow3j.devpack.annotations.OnDeployment;
import io.neow3j.devpack.annotations.Permission;
import io.neow3j.devpack.annotations.Safe;
import io.neow3j.devpack.annotations.SupportedStandard;
import io.neow3j.devpack.constants.CallFlags;
import io.neow3j.devpack.constants.NeoStandard;
import io.neow3j.devpack.contracts.ContractManagement;
import io.neow3j.devpack.events.Event3Args;

/** A minimal NEP-17 token for the n3-conform gate. Not audited; do not deploy it with real value. */
@DisplayName("Neow3jToken")
@ContractSourceCode("https://github.com/apeirs/n3-conform/blob/main/examples/neow3j/src/main/java/example/Neow3jToken.java")
@SupportedStandard(neoStandard = NeoStandard.NEP_17)
@Permission(contract = "*", methods = "onNEP17Payment")
public class Neow3jToken {

    static final byte[] totalSupplyKey = new byte[]{0x00};
    static final int balancePrefix = 1;

    @DisplayName("Transfer")
    @EventParameterNames({"from", "to", "amount"})  // without it the ABI says arg1..arg3 and n3-conform warns
    static Event3Args<Hash160, Hash160, Integer> onTransfer;

    @OnDeployment
    public static void deploy(Object data, boolean update) {
        if (update) return;
        Hash160 owner = (Hash160) data;
        int supply = 1_000_000_00;
        Storage.put(totalSupplyKey, supply);
        new StorageMap(balancePrefix).put(owner, supply);
        onTransfer.fire(null, owner, supply);
    }

    @Safe
    public static String symbol() {
        return "N3J";
    }

    @Safe
    public static int decimals() {
        return 2;
    }

    @Safe
    public static int totalSupply() {
        return Storage.getInt(totalSupplyKey);
    }

    @Safe
    public static int balanceOf(Hash160 account) throws Exception {
        if (!Hash160.isValid(account)) throw new Exception("account must be a 20-byte address");
        return new StorageMap(balancePrefix).getIntOrZero(account.toByteArray());
    }

    public static boolean transfer(Hash160 from, Hash160 to, int amount, Object data) throws Exception {
        if (!Hash160.isValid(from) || !Hash160.isValid(to)) throw new Exception("from and to must be 20-byte addresses");
        if (amount < 0) throw new Exception("amount must not be negative");
        StorageMap balances = new StorageMap(balancePrefix);
        int fromBalance = balances.getIntOrZero(from.toByteArray());
        if (fromBalance < amount || !Runtime.checkWitness(from)) return false;
        if (from != to && amount != 0) {
            balances.put(from.toByteArray(), fromBalance - amount);
            balances.put(to.toByteArray(), balances.getIntOrZero(to.toByteArray()) + amount);
        }
        onTransfer.fire(from, to, amount);
        if (new ContractManagement().getContract(to) != null) {
            Contract.call(to, "onNEP17Payment", CallFlags.All, new Object[]{from, amount, data});
        }
        return true;
    }
}
