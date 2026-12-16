"""Streamlit application entry point for TraceNet AI."""

from pathlib import Path
import sys

# Ensure repository root is importable when launched via `streamlit run`.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import httpx
import streamlit as st

from tracenet.config import get_settings


def fetch_backend_health(api_base_url: str) -> tuple[bool, dict | str]:
    """Query the FastAPI /health endpoint and return (ok, payload_or_error)."""
    url = f"{api_base_url.rstrip('/')}/health"
    try:
        response = httpx.get(url, timeout=3.0)
        response.raise_for_status()
        return True, response.json()
    except httpx.HTTPError as exc:
        return False, f"Unable to reach backend at {url}: {exc}"


def upload_pcap_file(
    api_base_url: str,
    filename: str,
    content: bytes,
) -> tuple[bool, dict | str]:
    """Upload a PCAP/PCAPNG capture to the FastAPI backend."""
    url = f"{api_base_url.rstrip('/')}/api/pcap/upload"
    try:
        response = httpx.post(
            url,
            files={"file": (filename, content, "application/octet-stream")},
            timeout=60.0,
        )
        if response.is_success:
            return True, response.json()
        detail = response.json().get("detail", response.text)
        return False, f"Upload failed ({response.status_code}): {detail}"
    except httpx.HTTPError as exc:
        return False, f"Request failed: {exc}"


def fetch_pcap_summary(api_base_url: str, analysis_id: str) -> tuple[bool, dict | str]:
    """Fetch traffic summary and flow records for an analysis_id."""
    url = f"{api_base_url.rstrip('/')}/api/pcap/{analysis_id}/summary"
    try:
        response = httpx.get(url, timeout=15.0)
        if response.is_success:
            return True, response.json()
        detail = response.json().get("detail", response.text)
        return False, f"Failed to load summary ({response.status_code}): {detail}"
    except httpx.HTTPError as exc:
        return False, f"Request failed: {exc}"


def fetch_pcap_packets(
    api_base_url: str,
    analysis_id: str,
    limit: int = 100,
    offset: int = 0,
) -> tuple[bool, dict | str]:
    """Fetch paginated extracted packet records for an analysis_id."""
    url = f"{api_base_url.rstrip('/')}/api/pcap/{analysis_id}/packets"
    try:
        response = httpx.get(
            url,
            params={"limit": limit, "offset": offset},
            timeout=15.0,
        )
        if response.is_success:
            return True, response.json()
        detail = response.json().get("detail", response.text)
        return False, f"Failed to load packets ({response.status_code}): {detail}"
    except httpx.HTTPError as exc:
        return False, f"Request failed: {exc}"


def _render_summary_section(summary_data: dict) -> None:
    """Display real extracted traffic metrics, protocol counts, IPs, ports, and flows."""
    summary = summary_data.get("summary", {})
    st.subheader(f"Traffic Summary — {summary_data.get('filename', '')}")
    st.caption(f"Analysis ID: `{summary_data.get('analysis_id', '')}`")

    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Total Packets", summary.get("total_packets", 0))
    col2.metric("Total Bytes", summary.get("total_bytes", 0))
    col3.metric("Unique Src IPs", summary.get("unique_src_ips", 0))
    col4.metric("Unique Dst IPs", summary.get("unique_dst_ips", 0))
    col5.metric("Flows", summary_data.get("flow_count", 0))

    if summary.get("total_packets", 0) == 0:
        st.warning("This capture file contains 0 packets.")
        return

    left_col, right_col = st.columns(2)
    with left_col:
        st.markdown("**Protocol Distribution**")
        proto_dist = summary.get("protocol_distribution", {})
        if proto_dist:
            proto_rows = [
                {"Protocol": proto, "Packets": count}
                for proto, count in proto_dist.items()
            ]
            st.dataframe(proto_rows, use_container_width=True, hide_index=True)
        else:
            st.write("No protocol records.")

    with right_col:
        st.markdown("**Top Destination Ports**")
        top_ports = summary.get("top_destination_ports", [])
        if top_ports:
            st.dataframe(top_ports, use_container_width=True, hide_index=True)
        else:
            st.write("No transport ports observed.")

    st.markdown("**Top Communicating IP Addresses**")
    top_ips = summary.get("top_communicating_ips", [])
    if top_ips:
        st.dataframe(top_ips, use_container_width=True, hide_index=True)
    else:
        st.write("No IP addresses observed.")

    st.markdown("**Communication Flows**")
    flows = summary_data.get("flows", [])
    if flows:
        st.dataframe(flows, use_container_width=True, hide_index=True)
    else:
        st.write("No flows observed.")


def _render_packets_section(api_base_url: str, analysis_id: str, total_packets: int) -> None:
    """Display paginated packet table from GET /api/pcap/{analysis_id}/packets."""
    st.subheader("Extracted Packets")
    if total_packets == 0:
        st.info("No packets to display for this capture.")
        return

    page_size = st.selectbox("Packets per page", options=[25, 50, 100, 250], index=1)
    max_offset = max(0, ((total_packets - 1) // page_size) * page_size)
    offset = int(
        st.number_input(
            "Offset",
            min_value=0,
            max_value=max_offset,
            value=0,
            step=page_size,
        )
    )

    ok, packet_payload = fetch_pcap_packets(
        api_base_url,
        analysis_id,
        limit=page_size,
        offset=offset,
    )
    if not ok or not isinstance(packet_payload, dict):
        st.error(str(packet_payload))
        return

    rows = []
    for pkt in packet_payload.get("packets", []):
        http_info = pkt.get("http_metadata") or {}
        http_summary = ""
        if http_info.get("message_type") == "request":
            http_summary = (
                f"{http_info.get('method', '')} {http_info.get('path', '')}"
            ).strip()
        elif http_info.get("message_type") == "response":
            http_summary = (
                f"HTTP {http_info.get('status_code', '')} {http_info.get('reason', '')}"
            ).strip()

        rows.append(
            {
                "#": pkt.get("packet_index"),
                "Timestamp": pkt.get("timestamp"),
                "Src IP": pkt.get("src_ip") or "-",
                "Dst IP": pkt.get("dst_ip") or "-",
                "Src Port": pkt.get("src_port") if pkt.get("src_port") is not None else "-",
                "Dst Port": pkt.get("dst_port") if pkt.get("dst_port") is not None else "-",
                "Protocol": pkt.get("protocol"),
                "Size (B)": pkt.get("packet_size"),
                "TCP Flags": pkt.get("tcp_flags") or "-",
                "DNS Query": pkt.get("dns_query") or "-",
                "HTTP": http_summary or "-",
            }
        )

    st.dataframe(rows, use_container_width=True, hide_index=True)


def render_app() -> None:
    """Render the TraceNet AI Streamlit application."""
    settings = get_settings()

    st.set_page_config(
        page_title=settings.app_name,
        layout="wide",
    )

    st.title(settings.app_name)
    st.caption(settings.app_full_name)

    with st.expander("Backend Connectivity (Phase 1 Health Check)", expanded=False):
        st.text(f"Configured API URL: {settings.api_base_url}")
        if st.button("Check Backend Health"):
            ok, result = fetch_backend_health(settings.api_base_url)
            if ok:
                st.success("Backend is reachable and healthy.")
                st.json(result)
            else:
                st.error(str(result))
                st.caption(
                    "Start the FastAPI backend with: "
                    "`uvicorn tracenet.backend.main:app --host 127.0.0.1 --port 8000`"
                )

    st.header("PCAP Traffic Analysis")
    max_mb = settings.max_upload_size_bytes // (1024 * 1024)
    uploaded = st.file_uploader(
        f"Upload a PCAP or PCAPNG capture file (max {max_mb} MB)",
        type=["pcap", "pcapng"],
    )

    if uploaded is not None and st.button("Analyze Capture", type="primary"):
        ok, upload_result = upload_pcap_file(
            settings.api_base_url,
            uploaded.name,
            uploaded.getvalue(),
        )
        if ok and isinstance(upload_result, dict):
            st.session_state["active_analysis_id"] = upload_result["analysis_id"]
            st.success(f"Analyzed `{upload_result['filename']}` successfully.")
        else:
            st.error(str(upload_result))

    active_id = st.session_state.get("active_analysis_id")
    if active_id:
        ok, summary_data = fetch_pcap_summary(settings.api_base_url, active_id)
        if ok and isinstance(summary_data, dict):
            _render_summary_section(summary_data)
            total_packets = summary_data.get("summary", {}).get("total_packets", 0)
            _render_packets_section(settings.api_base_url, active_id, total_packets)
        else:
            st.error(str(summary_data))


if __name__ == "__main__":
    render_app()
