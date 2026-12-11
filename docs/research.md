# Research: frameworks investigated, not adopted

Verified 2026-12-11 from each project's own GitHub README (primary source).
Claims below are limited to what those READMEs state.

## LangGraph — https://github.com/langchain-ai/langgraph
README: "Low-level orchestration framework for building stateful agents";
durable execution resuming after failure, human-in-the-loop inspection/
modification of state, short/long-term memory, MIT license.
Borrowed concept: stateful control loop with pause/approval and stopping.
Not adopted: dependency + ecosystem surface for an MVP whose loop fits in
one auditable module; supply-chain cost before concrete need.

## Pydantic AI — https://github.com/pydantic/pydantic-ai
README: typed agent loop, structured outputs validated against a declared
output type, typed tools/dependency injection, MIT license.
Borrowed concept: type is the contract — dataclasses + runtime validation
at every agent boundary. Not adopted: provider adapters and validation
stack are unnecessary weight for deterministic MVP agents.

## OpenHands — https://github.com/All-Hands-AI/OpenHands
README: self-hosted developer control center for coding agents; Docker
sandbox options, explicit warning that no-sandbox mode gives full
filesystem access, MIT license.
Borrowed concept: execution isolation and explicit blast-radius warnings.
Not adopted: Strata MVP execution is read-only by design; a coding-agent
runtime would invert the governance posture.

## CrewAI — https://github.com/crewAIInc/crewAI
README: role-based agent collaboration (Crews) plus event-driven Flows,
structured task outputs, human review, MIT license.
Borrowed concept: specialized roles with explicit task contracts.
Not adopted: role/backstory prompting is not a permission system; Strata
roles are enforced by contracts and governance, not persona text.

## Decision
Framework stacking avoided. Each framework solves a real problem; none is
needed until Strata has LLM-backed agents, durable multi-process state, or
write execution — each a separate governance decision with its own review.
Zero dependencies keeps the audit surface equal to this repository.
