.PHONY: install check test lint format typecheck clean audit help base twins scan report rerun chains chains-real

# Parallel test processes; 0 runs them serially.
TEST_JOBS ?= 4
# These assert wall-clock ratios, or give a real process or server at most 10 seconds, so they run
# one at a time after the rest. Add a test file here if it does either.
TIMING_TESTS := tests/labs/test_conformance_probe.py \
	tests/labs/test_safeforge_runtime.py \
	tests/proof/test_proof_attempt_evidence.py \
	tests/proof/test_proof_before_action.py \
	tests/test_agent_text.py \
	tests/test_analysis_budget.py \
	tests/test_analyzer.py \
	tests/test_authorization_probe.py \
	tests/test_canary.py \
	tests/test_canary_contract.py \
	tests/test_canary_identity.py \
	tests/test_canary_observe.py \
	tests/test_check_cli.py \
	tests/test_check_parity.py \
	tests/test_ci_postgres_guard.py \
	tests/test_connect_all.py \
	tests/test_connector.py \
	tests/test_coverage.py \
	tests/test_engine.py \
	tests/test_fleet_workers.py \
	tests/test_hostile_fixture.py \
	tests/test_hostile_perf.py \
	tests/test_llm_analyzer.py \
	tests/test_named_server_smoke.py \
	tests/test_pin_signing.py \
	tests/test_pkgverify.py \
	tests/test_project_scope.py \
	tests/test_protocol.py \
	tests/test_redacted_excerpt.py \
	tests/test_redaction.py \
	tests/test_redaction_pins.py \
	tests/test_repo_hygiene.py \
	tests/test_result_injection.py \
	tests/test_server_static_default.py \
	tests/test_signed_pin_fail_closed.py \
	tests/test_ssrf.py \
	tests/test_stdio_transport.py \
	tests/test_terminal_summary.py \
	tests/test_terminal_text.py \
	tests/test_transport_hygiene.py \
	tests/test_watcher.py

# $(call run_tests,OPTIONS,PATH). Two sessions: the second also runs when tests failed in the first
# (exit 1), but not after an interrupt or a usage error. A selection or a report given in
# PYTEST_ADDOPTS needs one session, so any value there runs everything serially in one.
ifeq ($(strip $(PYTEST_ADDOPTS)),)
define run_tests
status=0; \
uv run --locked pytest $(2) $(1) -n $(TEST_JOBS) $(addprefix --ignore=,$(TIMING_TESTS)) || status=$$?; \
if [ $$status -gt 1 ]; then exit $$status; fi; \
uv run --locked pytest $(1) -n 0 $(TIMING_TESTS) || status=$$?; \
exit $$status
endef
else
run_tests = uv run --locked pytest $(2) $(1) -n 0
endif

# Default target
help:
	@echo "MCPAudit — available targets:"
	@echo ""
	@echo "  install    Install all dependencies (including dev)"
	@echo "  test       Run the full test suite"
	@echo "  check      Run the full non-mutating local quality gate"
	@echo "  lint       Run ruff lint + format check + mypy"
	@echo "  format     Auto-format source files with ruff"
	@echo "  typecheck  Run mypy type checking (strict)"
	@echo "  clean      Remove build artifacts and __pycache__ directories"
	@echo "  audit      Run mcp-audit against your local MCP config"
	@echo "  base       Verify inert mcpforge fixture (REGEN=1 to replace)"
	@echo "  twins      Generate and verify the inert mutation range"
	@echo "  scan       Scan generated twins with direct detectors"
	@echo "  report     Render and compare the range results"
	@echo "  rerun      Generate, scan and report (ACCEPT=1 updates baseline)"
	@echo "  chains     Rank synthetic two-server chains and run the sandboxed canary"
	@echo "  chains-real  Discover configs with SHADOW_MCP=<path> (explicit opt-in)"
	@echo ""

install:
	uv sync --all-packages --locked --dev

base:
	uv run --locked python -m redteam.range.base.build $(if $(filter 1,$(REGEN)),--regen,)

twins:
	uv run --locked python -m redteam.range.gen

scan:
	uv run --locked python -m redteam.range.harness.scan $(if $(DISABLE),--disable $(DISABLE),)

report:
	uv run --locked python -m redteam.range.report $(if $(filter 1,$(ACCEPT)),--accept,)

rerun:
	uv run --locked python -m redteam.range.rerun $(if $(filter 1,$(ACCEPT)),--accept,)

chains:
	uv run --locked python -m redteam.chains run --config redteam/fixtures/servers/configs/git-plus-filesystem.json --reproduce

chains-real:
	@test -n "$(SHADOW_MCP)" || { echo "set SHADOW_MCP=<path-to-shadow-mcp>" >&2; exit 2; }
	PYTHONPATH="$(SHADOW_MCP)/src" uv run --locked python -m redteam.chains run --discover --reproduce --json build/redteam/chains/real-report.json --md build/redteam/chains/real-report.md

check:
	@command -v uv >/dev/null 2>&1 || { echo "uv is required; install it from https://docs.astral.sh/uv/" >&2; exit 127; }
	uv run --locked ruff check .
	uv run --locked ruff format --check
	uv run --locked mypy .
	$(call run_tests,-q)

test:
	$(call run_tests,-v,tests/)

lint:
	uv run --locked ruff check .
	uv run --locked ruff format --check
	uv run --locked mypy .

format:
	uv run --locked ruff check --fix src/ tests/
	uv run --locked ruff format src/ tests/

typecheck:
	uv run --locked mypy .

clean:
	rm -rf dist/ build/ .mypy_cache/ .ruff_cache/ .pytest_cache/
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

audit:
	uv run --locked mcp-audit check
