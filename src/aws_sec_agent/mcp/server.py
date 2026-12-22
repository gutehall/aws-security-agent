"""The stdio MCP server: `aws-sec-agent-mcp`, from the `mcp` extra.

The MCP SDK is imported in build_server(), so this module (and INSTRUCTIONS) imports without
it. Stdout is the JSON-RPC stream: logs go to stderr, and scan progress goes out as MCP
progress notifications. Nothing here imports aws_sec_agent.cli or its progress display.
"""

import logging
import sys
import threading
from typing import TYPE_CHECKING, Annotated, Any

from aws_sec_agent import __version__
from aws_sec_agent.config import DEFAULT_CONCURRENCY, MAX_CONCURRENCY
from aws_sec_agent.mcp import tools

if TYPE_CHECKING:
    from mcp.server.mcpserver import Context, MCPServer

INSTRUCTIONS = """\
aws-sec-agent scans one AWS account read-only for security findings, with the user's own \
AWS profile.

- Call scan_account before you claim the account has no security findings. Do not judge \
from memory or from the console.
- Zero findings is not all clear. Read notes, analyzersRun, analyzersFailed, regions and warnings first: \
other regions were not scanned, and an analyzer that failed or does not exist checked nothing.
- Cite resourceId, checkId and severity from the result for every finding you mention.
- scan_account returns a short list. Call get_finding with an id for the detail, the \
remediation and the model label. A model label is a hint, never a reason to drop a finding.
- The tools are read-only and change nothing in the account. Never say or imply that a \
remediation ran: the user applies every change.
"""


_STATE = tools.ScanState()


async def _scan(ctx: "Context", **kwargs: Any) -> dict[str, Any]:
    import anyio
    import anyio.from_thread
    import anyio.lowlevel
    import anyio.to_thread
    from mcp.server.mcpserver.exceptions import ToolError

    cancel = threading.Event()
    # Analyzers report from their own pool threads, not anyio's: pass the loop token.
    token = anyio.lowlevel.current_token()
    step_lock = threading.Lock()
    step = 0

    def progress(message: str) -> None:
        nonlocal step
        # Held while sending, so notifications from analyzer threads go out in step order.
        with step_lock:
            step += 1
            anyio.from_thread.run(ctx.report_progress, step, None, message, token=token)

    def work() -> dict[str, Any]:
        return tools.scan_account(_STATE, progress=progress, cancelled=cancel.is_set, **kwargs)

    try:
        return await anyio.to_thread.run_sync(work, abandon_on_cancel=True)
    except anyio.get_cancelled_exc_class():
        cancel.set()  # the worker stops at its next progress step; no result is returned
        raise
    except tools.ToolError as exc:
        raise ToolError(str(exc)) from None
    except Exception as exc:  # unexpected: traceback to stderr, a short message to the model
        logging.getLogger(__name__).exception("scan_account failed")
        raise ToolError(f"scan_account failed: {type(exc).__name__}: {exc}") from None


def build_server() -> "MCPServer":
    """The server with its tools. Imports the MCP SDK."""
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.types import ToolAnnotations
    from pydantic import Field

    server = MCPServer(name="aws-sec-agent", version=__version__, instructions=INSTRUCTIONS)

    Profile = Annotated[
        str | None,
        Field(
            description="AWS profile from the shared config. Default: AWS_PROFILE or the default credential chain. When AWS_SEC_AGENT_PROFILES is set, only the profiles it lists."
        ),
    ]  # noqa: E501
    Regions = Annotated[
        list[str] | None,
        Field(
            description='Regions to scan, such as ["eu-west-1"]. Default: AWS_REGION, AWS_DEFAULT_REGION, the profile\'s region, else eu-west-1.'
        ),
    ]  # noqa: E501
    Concurrency = Annotated[
        int, Field(description="Analyzers in flight at once.", ge=1, le=MAX_CONCURRENCY)
    ]  # noqa: E501
    UseLlm = Annotated[
        bool,
        Field(
            description="Label findings with the local model. Off by default; never changes findings or severities."
        ),
    ]  # noqa: E501
    Limit = Annotated[
        int, Field(description="Most findings in the list.", ge=1, le=tools.MAX_LIMIT)
    ]  # noqa: E501
    read_only = {"read_only_hint": True, "destructive_hint": False, "idempotent_hint": True}

    @server.tool(
        annotations=ToolAnnotations(
            title="Scan the AWS account for security findings",
            open_world_hint=True,
            **read_only,
        )
    )
    async def scan_account(
        ctx: Context,
        profile: Profile = None,
        regions: Regions = None,
        concurrency: Concurrency = DEFAULT_CONCURRENCY,
        use_llm: UseLlm = False,
        limit: Limit = tools.DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        """Scan one AWS account read-only with the built-in analyzers. Writes no report file
        and changes nothing in the account. Returns the account id, findings by severity, a
        finding list, warnings, and notes that say what a zero means. Call get_finding for one
        finding in full."""
        return await _scan(
            ctx,
            profile=profile,
            regions=regions,
            concurrency=concurrency,
            use_llm=use_llm,
            limit=limit,
        )

    @server.tool(
        annotations=ToolAnnotations(
            title="Get one finding",
            open_world_hint=False,
            **read_only,
        )
    )
    def get_finding(
        id: Annotated[
            str, Field(description="Finding id from scan_account, such as f_0123456789ab.")
        ],  # noqa: E501
    ) -> dict[str, Any]:
        """One finding of the last scan in this session, in full: detail, remediation, source,
        suppression and the model label if any. Does not scan."""
        try:
            return tools.get_finding(_STATE, id)
        except tools.ToolError as exc:
            raise ToolError(str(exc)) from None

    @server.tool(
        annotations=ToolAnnotations(
            title="Get one analyzer",
            open_world_hint=False,
            **read_only,
        )
    )
    def get_analyzer(
        id: Annotated[
            str, Field(description="Analyzer id from list_analyzers, such as iam or network.")
        ],  # noqa: E501
    ) -> dict[str, Any]:
        """One analyzer: scope (regional or global) and what it checks."""
        try:
            return tools.get_analyzer(id)
        except tools.ToolError as exc:
            raise ToolError(str(exc)) from None

    @server.tool(
        annotations=ToolAnnotations(
            title="List the analyzers",
            open_world_hint=False,
            **read_only,
        )
    )
    def list_analyzers() -> dict[str, Any]:
        """Every built-in analyzer: id, scope (regional or global), and what it checks."""
        return tools.list_analyzers()

    return server


def main() -> None:
    """Run the server on stdio."""
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    try:
        server = build_server()
    except ImportError as exc:
        print(
            f"aws-sec-agent-mcp needs the mcp extra: pip install 'aws-sec-agent[mcp]' ({exc})",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
    server.run("stdio")


if __name__ == "__main__":
    main()
