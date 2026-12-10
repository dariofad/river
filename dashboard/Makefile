.DEFAULT_GOAL := run

BROWSER ?= firefox
STREAMLIT = BROWSER="$(BROWSER)" uv run python -c \
	'import os, shutil, sys; from streamlit import cli_util; from streamlit.web.cli import main; \
	b = os.environ.get("BROWSER", ""); \
	cli_util.open_browser = (lambda u: cli_util._open_browser_with_command(b, u)) if b and shutil.which(b) else cli_util.open_browser; \
	sys.exit(main())'

.PHONY: run plot dash

run:
	@ $(STREAMLIT) run app.py

plot:
	@ $(STREAMLIT) run app.py -- --results-only

dash: plot
