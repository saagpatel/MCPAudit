"""Identity rules carried over from the previous discovery tool, adapted to plain arguments."""

from mcp_audit.source_identity import normalize_name, normalize_url, signature, stdio_reference


def _ref(command: str, *args: str) -> str:
    return stdio_reference(command, list(args))


def test_normalize_name_folds_separators_and_case() -> None:
    assert normalize_name("Personal_Ops") == "personal-ops"
    assert normalize_name("a-b") == normalize_name("a_b")


def test_normalize_url_drops_scheme_slash_query_and_userinfo() -> None:
    assert normalize_url("https://mcp.context7.com/mcp/") == "mcp.context7.com/mcp"
    assert normalize_url("https://u:p@h.test/x?token=1#f") == "h.test/x"


def test_npx_package_is_the_identity() -> None:
    assert _ref("npx", "-y", "@modelcontextprotocol/server-github") == "@modelcontextprotocol/server-github"
    assert _ref("npx", "@upstash/context7-mcp@latest") == "@upstash/context7-mcp"


def test_python_module_after_dash_m() -> None:
    assert _ref("uv", "run", "--directory", "/x", "python", "-m", "portfolio_health") == "portfolio_health"


def test_scripts_are_qualified_by_their_directory() -> None:
    assert _ref("node", "/a/b/start.mjs") == "b/start.mjs"
    assert _ref("node", "/projA/server.js") == "proja/server.js"
    assert _ref("python", "/svcB/handler.py") == "svcb/handler.py"
    assert _ref("/projA/main.py") == "proja/main.py"
    assert signature("node", ["/projA/server.js"], None) != signature("node", ["/projB/server.js"], None)


def test_plain_binary_keeps_its_basename() -> None:
    assert _ref("/Users/dev/.claude/bin/personal-ops-mcp") == "personal-ops-mcp"
    assert signature("engraph", ["serve"], None) == "cmd:engraph"
    assert signature(None, [], "https://x.y/mcp").startswith("url:")


def test_shell_shim_is_seen_through() -> None:
    a = _ref("sh", "-c", "node /projA/server.js")
    b = _ref("sh", "-c", "python /projB/main.py")
    assert (a, b) == ("proja/server.js", "projb/main.py")
