//! Движок `Canary` и `Before vs After` сравнения для `Staging` и `Packet Flow Simulator`.

use packet_core::SimulatedPacket;
use policy_ir::PolicyIr;
use serde::{Deserialize, Serialize};

use crate::evaluator::{
    CompiledPolicyIndex, EvaluationTrace, RuntimeEvaluationEnv, Verdict, evaluate_packet_indexed,
};

/// Эталонный тестовый поток для проверки регрессий до коммита (`Staging` / `Canary`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanaryFlow {
    pub name: String,
    pub packet: SimulatedPacket,
    pub expected_verdict: Verdict,
}

/// Результат прогона одного Canary-потока.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryResult {
    pub name: String,
    pub passed: bool,
    pub expected_verdict: Verdict,
    pub actual_verdict: Verdict,
    pub trace: EvaluationTrace,
}

/// Сравнение поведения пакета на текущей (`before`) и новой (`after`) политике.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeforeAfterComparison {
    pub verdict_changed: bool,
    pub before: EvaluationTrace,
    pub after: EvaluationTrace,
}

/// Запускает набор контрольных Canary-потоков на политике-кандидате.
#[must_use]
pub fn run_canary_suite(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    flows: &[CanaryFlow],
) -> Vec<CanaryResult> {
    let index = CompiledPolicyIndex::build(ir, env);
    flows
        .iter()
        .map(|flow| {
            let trace = evaluate_packet_indexed(ir, env, &index, &flow.packet);
            CanaryResult {
                name: flow.name.clone(),
                passed: trace.verdict == flow.expected_verdict,
                expected_verdict: flow.expected_verdict,
                actual_verdict: trace.verdict,
                trace,
            }
        })
        .collect()
}

/// Сравнивает решение для одного пакета между старой и новой ревизией (`Before/After`).
#[must_use]
pub fn compare_before_after(
    before_ir: &PolicyIr,
    after_ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    pkt: &SimulatedPacket,
) -> BeforeAfterComparison {
    let before_idx = CompiledPolicyIndex::build(before_ir, env);
    let after_idx = CompiledPolicyIndex::build(after_ir, env);
    let before = evaluate_packet_indexed(before_ir, env, &before_idx, pkt);
    let after = evaluate_packet_indexed(after_ir, env, &after_idx, pkt);
    BeforeAfterComparison {
        verdict_changed: before.verdict != after.verdict
            || before.matched_rule_id != after.matched_rule_id,
        before,
        after,
    }
}
