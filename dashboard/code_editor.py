from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Literal

import streamlit as st

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent

_HTML = """
<div class="ce-wrap">
  <div class="ce-label"></div>
  <div class="ce-box">
    <div class="ce-gutter" aria-hidden="true"></div>
    <div class="ce-stage">
      <pre class="ce-hl" aria-hidden="true"></pre>
      <textarea
        class="ce-ta"
        spellcheck="false"
        autocapitalize="off"
        autocomplete="off"
      ></textarea>
    </div>
  </div>
  <div class="ce-hint">
    Tab / Shift+Tab: indent · Ctrl+Enter or click outside: apply
  </div>
</div>
"""

_CSS = """
:host {
  display: block;
  width: 100%;
  font-family: var(--st-font, system-ui, sans-serif);
}
* { box-sizing: border-box; }
.ce-label {
  font-size: 0.85rem;
  margin-bottom: 0.35rem;
  color: var(--st-text-color, inherit);
}
.ce-label:empty {
  display: none;
}
.ce-box {
  display: flex;
  border: 1px solid rgba(128, 128, 128, 0.35);
  border-radius: 0.5rem;
  background: var(--st-secondary-background-color, #1e1e24);
  overflow: hidden;
}
.ce-box:focus-within {
  border-color: var(--st-primary-color, #ff4b4b);
}
.ce-gutter, .ce-hl, .ce-ta {
  margin: 0;
  font: 13px/20px var(--st-code-font, ui-monospace, SFMono-Regular, Menlo, monospace);
  padding: 10px 8px;
  tab-size: 4;
  white-space: pre;
}
.ce-gutter {
  min-width: 3rem;
  text-align: right;
  user-select: none;
  overflow: hidden;
  color: rgba(128, 128, 128, 0.8);
  border-right: 1px solid rgba(128, 128, 128, 0.2);
}
.ce-gutter .err {
  color: #ff4b4b;
  font-weight: 700;
}
.ce-stage {
  position: relative;
  flex: 1;
  background: var(--st-background-color, transparent);
  overflow: hidden;
}
.ce-hl {
  position: absolute;
  inset: 0;
  pointer-events: none;
  overflow: hidden;
  color: var(--st-text-color, inherit);
}
.ce-ta {
  position: relative;
  display: block;
  width: 100%;
  height: 100%;
  border: 0;
  outline: none;
  resize: none;
  background: transparent;
  color: transparent;
  caret-color: var(--st-text-color, #ff4b4b);
  overflow: auto;
}
.ce-ta::selection {
  background: rgba(100, 160, 255, 0.28);
  color: transparent;
}
.ce-hint {
  margin-top: 0.25rem;
  font-size: 0.74rem;
  opacity: 0.7;
  color: var(--st-text-color, inherit);
}
/* Universal palette with readable contrast on both light and dark themes */
.hl-com { color: #6a9955; font-style: italic; }
.hl-str { color: #c96a38; }
.hl-kw  { color: #9c51e0; font-weight: 600; }
.hl-api { color: #2aa198; font-weight: 600; }
.hl-num { color: #268bd2; }
"""

_JS = r"""
const RULES = {
  python: new RegExp(
    [
      "(?<com>#[^\\n]*)",
      "(?<str>\"\"\"[\\s\\S]*?\"\"\"|'''[\\s\\S]*?'''|\"(?:\\\\.|[^\"\\\\\\n])*\"|'(?:\\\\.|[^'\\\\\\n])*')",
      "\\b(?<kw>import|from|with|as|for|in|if|elif|else|while|break|continue|def|return|try|except|finally|raise|pass|and|or|not|is|True|False|None)\\b",
      "\\b(?<api>RiverSession|ebpf_format|get_time_array|HOST|CYCLES|MANIFEST_TEXT|MANIFEST|REDIS_HOST|REDIS_PORT|REDIS_DB|np)\\b",
      "\\b(?<num>0x[0-9a-fA-F]+|\\d+(?:\\.\\d+)?)\\b",
    ].join("|"),
    "gm"
  ),
  yaml: new RegExp(
    [
      "(?<com>#[^\\n]*)",
      "(?<str>\"(?:\\\\.|[^\"\\\\\\n])*\"|'(?:\\\\.|[^'\\\\\\n])*')",
      "(?<api>^[ \\t-]*(?:[A-Za-z0-9_.-]+)(?=\\s*:)|\\$[A-Z_]+)",
      "\\b(?<kw>true|false|null)\\b",
      "\\b(?<num>0x[0-9a-fA-F]+|-?\\d+(?:\\.\\d+)?)\\b",
    ].join("|"),
    "gm"
  ),
};

const esc = (s) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function highlight(text, lang) {
  const rx = RULES[lang] || RULES.python;
  rx.lastIndex = 0;
  let out = "";
  let last = 0;
  let m;
  while ((m = rx.exec(text)) !== null) {
    out += esc(text.slice(last, m.index));
    const kind = Object.keys(m.groups).find((k) => m.groups[k] !== undefined);
    out += `<span class="hl-${kind}">${esc(m[0])}</span>`;
    last = m.index + m[0].length;
  }
  return out + esc(text.slice(last)) + (text.endsWith("\n") ? " " : "");
}

export default function(component) {
  const { data, parentElement, setStateValue } = component;
  const wrap = parentElement.querySelector(".ce-wrap");
  const label = wrap.querySelector(".ce-label");
  const box = wrap.querySelector(".ce-box");
  const gutter = wrap.querySelector(".ce-gutter");
  const hl = wrap.querySelector(".ce-hl");
  const ta = wrap.querySelector(".ce-ta");

  const lang = data.language || "python";
  label.textContent = data.label || "";
  box.style.height = (data.height || 480) + "px";
  wrap.dataset.lang = lang;
  wrap.dataset.indent = lang === "yaml" ? "2" : "4";
  wrap.dataset.errLine = String(data.errorLine || 0);

  const syncScroll = () => {
    gutter.scrollTop = ta.scrollTop;
    hl.scrollTop = ta.scrollTop;
    hl.scrollLeft = ta.scrollLeft;
  };

  const render = () => {
    const err = parseInt(wrap.dataset.errLine || "0", 10);
    const count = ta.value.split("\n").length;
    let nums = "";
    for (let i = 1; i <= count; i++) {
      nums += i === err ? `<div class="err">${i}</div>` : `<div>${i}</div>`;
    }
    gutter.innerHTML = nums;
    hl.innerHTML = highlight(ta.value, wrap.dataset.lang);
    syncScroll();
  };

  const rev = String(data.revision ?? 0);
  const val = data.value ?? "";
  const focused =
    parentElement.activeElement === ta || document.activeElement === ta;
  if (
    !wrap.dataset.ready ||
    wrap.dataset.rev !== rev ||
    (!focused && ta.value !== val)
  ) {
    ta.value = val;
    wrap.dataset.committed = val;
    wrap.dataset.rev = rev;
  }
  render();

  if (wrap.dataset.ready) return;
  wrap.dataset.ready = "1";

  const commit = () => {
    if (ta.value !== wrap.dataset.committed) {
      wrap.dataset.committed = ta.value;
      setStateValue("value", ta.value);
    }
  };

  ta.addEventListener("scroll", syncScroll);
  ta.addEventListener("input", render);
  ta.addEventListener("blur", commit);

  ta.addEventListener("keydown", (e) => {
    const indent = parseInt(wrap.dataset.indent || "4", 10);
    const unit = " ".repeat(indent);
    const v = ta.value;
    const s = ta.selectionStart;
    const end = ta.selectionEnd;

    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      commit();
      return;
    }

    if (e.key === "Tab") {
      e.preventDefault();
      const lineStart = v.lastIndexOf("\n", s - 1) + 1;
      if (!e.shiftKey && s === end) {
        const pad = " ".repeat(indent - ((s - lineStart) % indent));
        ta.setRangeText(pad, s, end, "end");
        render();
        return;
      }
      const effEnd = end > s && v[end - 1] === "\n" ? end - 1 : end;
      const nl = v.indexOf("\n", effEnd);
      const lineEnd = nl === -1 ? v.length : nl;
      const updated = v
        .slice(lineStart, lineEnd)
        .split("\n")
        .map((line) => {
          if (e.shiftKey) {
            return line.replace(new RegExp("^ {1," + indent + "}"), "");
          }
          return line.length || s === end ? unit + line : line;
        })
        .join("\n");
      ta.setRangeText(updated, lineStart, lineEnd, "select");
      render();
      return;
    }

    if (e.key === "Enter" && !e.shiftKey && !e.altKey) {
      e.preventDefault();
      const lineStart = v.lastIndexOf("\n", s - 1) + 1;
      const before = v.slice(lineStart, s);
      let pad = (before.match(/^ */) || [""])[0];
      if (before.replace(/#.*$/, "").trimEnd().endsWith(":")) pad += unit;
      ta.setRangeText("\n" + pad, s, end, "end");
      render();
    }
  });
}
"""

_editor_component = st.components.v2.component(
    "river_code_editor",
    html=_HTML,
    css=_CSS,
    js=_JS,
)


def format_python_code(code: str) -> str:
    """Formats Python code via `ruff format`."""
    venv_ruff = REPOSITORY_ROOT / ".venv" / "bin" / "ruff"
    ruff_bin = str(venv_ruff) if venv_ruff.is_file() else shutil.which("ruff")
    if not ruff_bin:
        raise RuntimeError("`ruff` formatter is not available in this environment.")
    result = subprocess.run(
        [ruff_bin, "format", "--stdin-filename", "simulation_script.py", "-"],
        input=code,
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Could not format Python code.")
    return result.stdout


def code_editor(
    label: str,
    *,
    state_key: str,
    language: Literal["python", "yaml"] = "python",
    height: int = 480,
    error_line: int | None = None,
) -> str:
    """Renders a minimal highlighted code editor synced with `st.session_state`."""
    widget_key = f"_ce_widget_{state_key}"
    shadow_key = f"_ce_last_{state_key}"
    rev_key = f"_ce_rev_{state_key}"

    canonical = str(st.session_state.get(state_key, ""))
    if st.session_state.get(shadow_key) != canonical:
        st.session_state[rev_key] = int(st.session_state.get(rev_key, 0)) + 1
        st.session_state[shadow_key] = canonical
        if isinstance(st.session_state.get(widget_key), dict):
            st.session_state[widget_key]["value"] = canonical

    def _on_change() -> None:
        comp_state = st.session_state.get(widget_key)
        if isinstance(comp_state, dict) and comp_state.get("value") is not None:
            updated = str(comp_state["value"])
            st.session_state[state_key] = updated
            st.session_state[shadow_key] = updated

    result = _editor_component(
        key=widget_key,
        data={
            "label": label,
            "value": canonical,
            "language": language,
            "height": height,
            "errorLine": error_line or 0,
            "revision": int(st.session_state.get(rev_key, 1)),
        },
        default={"value": canonical},
        on_value_change=_on_change,
    )

    value = canonical if result.value is None else str(result.value)
    st.session_state[state_key] = value
    st.session_state[shadow_key] = value
    return value
