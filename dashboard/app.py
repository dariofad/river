from __future__ import annotations

import sys

import streamlit as st
from manifest_tools import CLIENT_DIR


def main() -> None:
    if str(CLIENT_DIR) not in sys.path:
        sys.path.insert(0, str(CLIENT_DIR))

    st.set_page_config(page_title="River Dashboard", layout="wide")
    results_only = "--results-only" in sys.argv[1:]
    st.session_state["results_only_mode"] = results_only

    if results_only:
        page = st.navigation(
            [st.Page("pages/results.py", title="Results", default=True)],
            position="hidden",
        )
    else:
        page = st.navigation(
            [
                st.Page("pages/upload.py", title="1. Model & Demo", default=True),
                st.Page("pages/manifest.py", title="2. Manifest"),
                st.Page("pages/simulation.py", title="3. Simulation"),
                st.Page("pages/results.py", title="4. Results"),
            ],
            position="sidebar",
        )
    page.run()


if __name__ == "__main__":
    main()
