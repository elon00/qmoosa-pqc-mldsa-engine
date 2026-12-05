-- Grounded in qmoosa-pqc-mldsa-engine (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_mldsa_engineUnitCostWei : Nat := 100000
def qmoosa_pqc_mldsa_engineMaxCap : Nat := 10000
def qmoosa_pqc_mldsa_engineDecimals : Nat := 18
inductive QmoosaPqcMldsaEngineErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
