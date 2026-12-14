RUN := uv run --locked --no-editable

.PHONY: run test check build
run:
	$(RUN) notes $(ARGS)

test:
	$(RUN) pytest -q

check:
	$(RUN) ruff check .
	$(RUN) ruff format --check .
	$(RUN) notes --help

build:
	uv build
