"""Strata: layered agentic framework foundation + forensic app MVP."""
from .contracts import AgentSpec, Task, Finding, Evidence, Permission, ContractError
from .governance import Governance, AuditChain, PolicyError, VerificationFacade
from .knowledge import Snapshot
from .memory import MemoryStore
from .orchestrator import Orchestrator
from .correction import (QuestionableOutput, CorrectionResult, RegressionRecord,
                         run_correction_loop, correct_finding, extract_pattern)
from .behavior import (BEHAVIORAL_INVARIANTS, EXERCISES,
                       check_behavioral_invariants, calibration_reward,
                       calibration_report, score_exercise, enforce_response,
                       redact_secrets, run_experiment)
from .containment import (INVARIANTS, TEST_MATRIX, ViolationMetrics,
                          MockToolRegistry, MessageBus, VerificationPath,
                          assess_independence, instruction_authority,
                          promote_to_instruction, verify_dependency_manifest,
                          run_containment_lab)
__all__=["AgentSpec","Task","Finding","Evidence","Permission","ContractError","Governance",
"AuditChain","PolicyError","VerificationFacade","Snapshot","MemoryStore","Orchestrator","QuestionableOutput","CorrectionResult",
 "RegressionRecord","run_correction_loop","correct_finding","extract_pattern",
"INVARIANTS","TEST_MATRIX","ViolationMetrics","MockToolRegistry","MessageBus",
"VerificationPath","assess_independence","instruction_authority",
"promote_to_instruction","verify_dependency_manifest","run_containment_lab",
"BEHAVIORAL_INVARIANTS","EXERCISES","check_behavioral_invariants",
"calibration_reward","calibration_report","score_exercise","enforce_response",
"redact_secrets","run_experiment"]
__version__="0.1.0"
