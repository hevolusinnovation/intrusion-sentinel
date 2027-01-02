# Specification Quality Checklist: Who may open the page is set in one place, and a row of Azure opens a detail

**Purpose**: Validate specification completeness and quality before proceeding to planning
**Created**: 2027-01-01
**Feature**: [spec.md](../spec.md)

## Content Quality

- [x] No implementation details (languages, frameworks, APIs)
- [x] Focused on user value and business needs
- [x] Written for non-technical stakeholders
- [x] All mandatory sections completed

## Requirement Completeness

- [x] No [NEEDS CLARIFICATION] markers remain
- [x] Requirements are testable and unambiguous
- [x] Success criteria are measurable
- [x] Success criteria are technology-agnostic (no implementation details)
- [x] All acceptance scenarios are defined
- [x] Edge cases are identified
- [x] Scope is clearly bounded
- [x] Dependencies and assumptions identified

## Feature Readiness

- [x] All functional requirements have clear acceptance criteria
- [x] User scenarios cover primary flows
- [x] Feature meets measurable outcomes defined in Success Criteria
- [x] No implementation details leak into specification

## Notes

- The three decisions that belonged to the owner were asked and answered on 2027-01-01, with the owner's correction of
  the first draft (on Azure the rule in the network security group is all a person writes). See Clarifications.
- The specification names the existing commands and settings (`xrc-page`, `MCP_ALLOW`, `--no-dashboard`) as the other
  specifications of this project do: they are what a person types, not a design.
- It depends on a bug fix made apart: the machine's list is kept across runs of the installer.
- The fixed numbers of FR-005 (failed readings before the mode is not in force) and FR-020 (public addresses in a
  day) are left to the plan, which must state them.
- Still for the owner to know when reading: an existing machine on Azure changes lock at its next run of the guided
  setup without a question (FR-003); after the setup ends nothing refuses a rule opened to everyone, the machine only
  reports it from its own log (FR-021); a machine that stops answering as the Azure machine of the setup falls back to
  the machine's list, which on Azure holds no office address.
