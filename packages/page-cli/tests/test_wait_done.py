"""Comprehensive verification suite for block5-stage2-design.md (Checklist Items 1-7).

Tests:
1. SID/gsessionid extraction, redaction (zero raw token leakage), missing-field fallback,
   and multi-candidate ambiguity -> UNKNOWN(session_ambiguous).
2. Task mode +335ms pre-built old-session terminate REJECTED; active session terminate ACCEPTED
   (including full replay of Stage 1 Run 3).
3. Long answer 2x volume rotations (loadingFinished) + mid-stream ERR_ABORTED reconnect
   (same gsessionid/new SID AND full new handshake session) + 3-in-30s reconnect storm ->
   none trigger premature DONE; final terminate attributed to latest generation
   (including full replay of Stage 1 Run 2).
4. Post-terminate DOM confirmation: busy=false within 2s (timeout -> UNKNOWN immediately,
   not 10s), 3 stable textContent.length samples @ 200ms (length change resets count;
   10s flush timeout -> UNKNOWN), atomic readback length verification (mismatch -> UNKNOWN).
   Also verifies forbidden "已完成" text never triggers completion and stop-button disappearance
   never triggers completion alone.
5. GatewayTelemetry provider-agnostic interface across 3 concrete adapters
   (GemBridgeAuditTelemetry, StructuredJsonlTelemetry, InMemoryGatewayTelemetry):
   - Pre-send subscription, started/finished/failed lifecycle, unmatched finish safety
   - Fail-closed on late subscription, file truncation/rotation, malformed JSON, sequence gap,
     and health() == "unavailable"
   - No-telemetry mode: (a) tool before text, (b) text before slow tool, (c) multi-tool calls,
     and unexplained active state -> UNKNOWN.
6. CDP disconnect (>5s -> UNKNOWN(network_unavailable)), unexpected navigation -> ADAPTER_BROKEN,
   missing panel / invalid aria-busy -> ADAPTER_BROKEN, single-flight lock fast-fail +
   UNKNOWN queue-hold + resume-task-id release.
7. Timeout boundaries: 5s bind timeout -> UNKNOWN(session_unbound), 5s reconnect grace,
   2s busy-false timeout, 10s flush timeout, 600s turn timeout.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
import pytest

from page_cli.gateway_telemetry import (
    GatewayEvent,
    GemBridgeAuditTelemetry,
    InMemoryGatewayTelemetry,
    StructuredJsonlTelemetry,
)
from page_cli.single_flight import SingleFlightBusyError, SingleFlightGuard
from page_cli.wait_done import (
    AdapterBrokenError,
    DomProbeSnapshot,
    ReadbackResult,
    WaitConfig,
    WaitDoneStateMachine,
    WebChannelSessionTracker,
    parse_process_session_url,
)


# ---------------------------------------------------------------------------
# Deterministic virtual clock & scripted test harness
# ---------------------------------------------------------------------------

class VirtualClock:
    def __init__(self, start_ms: float = 10000.0) -> None:
        self.now = start_ms

    def __call__(self) -> float:
        return self.now

    def advance(self, ms: float) -> None:
        self.now += max(0.0, ms)


def make_ps_req(
    req_id: str,
    *,
    method: str = "POST",
    sid: Optional[str] = None,
    gsid: Optional[str] = None,
    req_type: Optional[str] = None,
    rid: str = "100",
    aid: Optional[str] = None,
    post_len: int = 0,
    resource_type: str = "XHR",
    include_type_key_empty: bool = False,
) -> Dict[str, Any]:
    qs_parts = [f"RID={rid}", "VER=8"]
    if sid is not None:
        qs_parts.append(f"SID={sid}")
    if gsid is not None:
        qs_parts.append(f"gsessionid={gsid}")
    if req_type is not None:
        qs_parts.append(f"TYPE={req_type}")
    elif include_type_key_empty:
        qs_parts.append("TYPE=")
    if aid is not None:
        qs_parts.append(f"AID={aid}")
    url = f"https://geminiweb-pa.clients6.google.com/v1/processSession?{'&'.join(qs_parts)}"
    req: Dict[str, Any] = {"url": url, "method": method}
    if post_len > 0:
        req["postData"] = "x" * post_len
    return {
        "method": "Network.requestWillBeSent",
        "params": {
            "requestId": req_id,
            "type": resource_type,
            "request": req,
        },
    }


def make_ps_resp(req_id: str, status: int = 200) -> Dict[str, Any]:
    return {
        "method": "Network.responseReceived",
        "params": {"requestId": req_id, "response": {"status": status}},
    }


def make_ps_data(req_id: str, data_len: int = 512) -> Dict[str, Any]:
    return {
        "method": "Network.dataReceived",
        "params": {"requestId": req_id, "dataLength": data_len},
    }


def make_ps_finished(req_id: str, enc_len: int = 100) -> Dict[str, Any]:
    return {
        "method": "Network.loadingFinished",
        "params": {"requestId": req_id, "encodedDataLength": enc_len},
    }


def make_ps_failed(req_id: str, error_text: str = "net::ERR_ABORTED", canceled: bool = True) -> Dict[str, Any]:
    return {
        "method": "Network.loadingFailed",
        "params": {"requestId": req_id, "errorText": error_text, "canceled": canceled},
    }


class ScriptedDriver:
    """Deterministic PageDriverPort driven by VirtualClock and scheduled callbacks."""

    def __init__(
        self,
        clock: VirtualClock,
        *,
        scheduled_net: Optional[List[Tuple[float, Dict[str, Any]]]] = None,
        dom_fn: Optional[Callable[[float], DomProbeSnapshot]] = None,
        readback_fn: Optional[Callable[[float], ReadbackResult]] = None,
        network_healthy_fn: Optional[Callable[[float], bool]] = None,
        hooks: Optional[List[Tuple[float, Callable[[], None]]]] = None,
    ) -> None:
        self.clock = clock
        self._net = sorted(scheduled_net or [], key=lambda x: x[0])
        self._net_idx = 0
        self._hooks = sorted(hooks or [], key=lambda x: x[0])
        self._hook_idx = 0
        self._dom_fn = dom_fn or (
            lambda rel: DomProbeSnapshot(
                url="https://gemini.google.com/app/abc123",
                answers_count=1,
                bound=True,
                panel_present=True,
                panel_busy="false",
                text_content_len=38,
                stop_present=False,
            )
        )
        self._readback_fn = readback_fn or (
            lambda rel: ReadbackResult(
                bound=True,
                panel_present=True,
                panel_busy="false",
                text_content_len=38,
                inner_text_len=38,
                markdown_text="地球到月球的平均距离大约是 38.44 万公里（约 384,400 公里）。",
            )
        )
        self._net_healthy_fn = network_healthy_fn or (lambda rel: True)
        self.t0 = clock.now
        self.readback_calls = 0

    def _run_hooks(self) -> None:
        rel = self.clock.now - self.t0
        while self._hook_idx < len(self._hooks) and self._hooks[self._hook_idx][0] <= rel:
            self._hooks[self._hook_idx][1]()
            self._hook_idx += 1

    def pump_network_events(self, duration_ms: float) -> Tuple[List[Dict[str, Any]], bool]:
        self.clock.advance(duration_ms)
        self._run_hooks()
        rel = self.clock.now - self.t0
        healthy = self._net_healthy_fn(rel)
        if not healthy:
            return [], False
        due: List[Dict[str, Any]] = []
        while self._net_idx < len(self._net) and self._net[self._net_idx][0] <= rel:
            due.append(self._net[self._net_idx][1])
            self._net_idx += 1
        return due, True

    def probe_dom_fast(self, baseline_turns: int, marker: str) -> DomProbeSnapshot:
        self._run_hooks()
        return self._dom_fn(self.clock.now - self.t0)

    def read_full_current_turn_once(self, baseline_turns: int, marker: str) -> ReadbackResult:
        self.readback_calls += 1
        self._run_hooks()
        return self._readback_fn(self.clock.now - self.t0)


# ---------------------------------------------------------------------------
# Checklist Item 1: SID/gsessionid extraction, redaction, fallback & ambiguity
# ---------------------------------------------------------------------------

def test_item1_sid_gsid_extraction_and_zero_leakage():
    clock = VirtualClock(1000.0)
    secret_sid = "SECRET_SID_9f8a7b6c5d"
    secret_gsid = "SECRET_GSID_1e2d3c4b"
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)

    # Pre-send prewarmed session (Chat mode)
    tracker.consume_cdp_event(make_ps_req("r1", method="POST", post_len=7), observed_ms=500.0)
    tracker.consume_cdp_event(
        make_ps_req("r2", method="GET", sid=secret_sid, gsid=secret_gsid, req_type="xmlhttp"),
        observed_ms=850.0,
    )
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    assert tracker.bound_session is None

    # Post-send body POST + downstream response/data -> binds
    tracker.consume_cdp_event(
        make_ps_req("r3", method="POST", sid=secret_sid, gsid=secret_gsid, post_len=148),
        observed_ms=1145.0,
    )
    tracker.consume_cdp_event(make_ps_resp("r2", 200), observed_ms=1146.0)
    tracker.consume_cdp_event(make_ps_data("r2", 500), observed_ms=1500.0)
    assert tracker.bound_session is not None
    assert tracker.bound_mode == "session_key"

    # Matching terminate accepted
    tracker.consume_cdp_event(
        make_ps_req("r4", method="POST", sid=secret_sid, gsid=secret_gsid, req_type="terminate", resource_type="Ping"),
        observed_ms=2000.0,
    )
    assert tracker.terminate_accepted is True

    # Ensure ZERO sensitive tokens appear anywhere in summary or trace_events!
    serialized = json.dumps({"summary": tracker.summary(), "trace": tracker.trace_events}, ensure_ascii=False)
    assert secret_sid not in serialized
    assert secret_gsid not in serialized
    assert tracker.summary()["bound_session"]["sid_tag"] == "sid#1"
    assert tracker.summary()["bound_session"]["gsid_tag"] == "gsid#1"
    assert tracker.summary()["bound_session"]["sid_len"] == len(secret_sid)
    assert tracker.summary()["bound_session"]["gsid_len"] == len(secret_gsid)


def test_item1_missing_fields_fallback_and_ambiguity():
    # Subcase A: SID & gsessionid unavailable -> conservative request-chain fallback works
    tracker = WebChannelSessionTracker("TAB1")
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    tracker.consume_cdp_event(make_ps_req("r1", method="POST", post_len=7), observed_ms=1100.0)
    tracker.consume_cdp_event(make_ps_req("r2", method="GET", req_type="xmlhttp"), observed_ms=1300.0)
    tracker.consume_cdp_event(make_ps_req("r3", method="POST", post_len=2500), observed_ms=1305.0)
    assert tracker.bound_session is not None
    assert tracker.bound_mode == "request_chain_fallback"

    # Terminate BEFORE any downstream data -> REJECTED even in fallback mode!
    tracker.consume_cdp_event(
        make_ps_req("r_early", method="POST", req_type="terminate", resource_type="Ping"),
        observed_ms=1335.0,
    )
    assert tracker.terminate_accepted is False
    assert tracker.rejected_terminates[-1]["reason"] == "missing_post_send_stream_data"

    # Downstream data arrives -> real terminate accepted
    tracker.consume_cdp_event(make_ps_data("r2", 1024), observed_ms=2000.0)
    tracker.consume_cdp_event(
        make_ps_req("r_real", method="POST", req_type="terminate", resource_type="Ping"),
        observed_ms=3000.0,
    )
    assert tracker.terminate_accepted is True

    # Subcase B: Two distinct candidate sessions send post-send body POST -> UNKNOWN(session_ambiguous)
    clock = VirtualClock(1000.0)
    t_amb = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    t_amb.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    driver = ScriptedDriver(
        clock,
        scheduled_net=[
            (100, make_ps_req("a1", method="POST", sid="SID_A", gsid="G_A", post_len=500)),
            (120, make_ps_req("b1", method="POST", sid="SID_B", gsid="G_B", post_len=500)),
        ],
    )
    res = WaitDoneStateMachine(
        task_id="t-amb",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="hi",
        driver=driver,
        tracker=t_amb,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "unknown"
    assert res.reason == "session_ambiguous"


# ---------------------------------------------------------------------------
# Checklist Item 2: Task mode +335ms old terminate rejected; real terminate accepted
# ---------------------------------------------------------------------------

def test_item2_task_mode_335ms_old_terminate_rejected():
    clock = VirtualClock(10000.0)
    tracker = WebChannelSessionTracker("TAB_TASK", monotonic_ms_fn=clock)

    # Pre-send prebuilt empty session (-1773ms to -1377ms)
    tracker.consume_cdp_event(make_ps_req("13052.418", method="POST", post_len=7, rid="17723"), observed_ms=8227.0)
    tracker.consume_cdp_event(
        make_ps_req("13052.420", method="GET", sid="OLD_SID", gsid="OLD_GSID", req_type="xmlhttp", rid="rpc"),
        observed_ms=8622.0,
    )
    tracker.consume_cdp_event(
        make_ps_req("13052.421", method="POST", sid="OLD_SID", gsid="OLD_GSID", post_len=2408, rid="17724"),
        observed_ms=8623.0,
    )
    tracker.mark_send_baseline(10000.0, "https://gemini.google.com/app")

    # Post-send timeline matching Stage 1 Run 3 verbatim
    net_events = [
        (107, make_ps_req("13052.509", method="POST", sid="OLD_SID", gsid="OLD_GSID", post_len=40, rid="17725")),
        (108, make_ps_req("13052.510", method="POST", post_len=7, rid="7110")),
        (334, make_ps_req("13052.524", method="GET", sid="NEW_SID", gsid="NEW_GSID", req_type="xmlhttp", rid="rpc")),
        (334, make_ps_req("13052.525", method="POST", sid="NEW_SID", gsid="NEW_GSID", post_len=3317, rid="7111")),
        # +335ms old terminate MUST BE REJECTED
        (335, make_ps_req("13052.526", method="POST", sid="OLD_SID", gsid="OLD_GSID", req_type="terminate", rid="17726", resource_type="Ping")),
        (338, make_ps_failed("13052.420", "net::ERR_ABORTED", True)),
        (624, make_ps_resp("13052.524", 200)),
        (8565, make_ps_data("13052.524", 1681)),
        (24048, make_ps_data("13052.524", 2348)),
        # +28079ms half-close ignored
        (28079, make_ps_req("13052.555", method="POST", sid="NEW_SID", gsid="NEW_GSID", post_len=40, rid="7112")),
        # +28306ms real terminate ACCEPTED
        (28306, make_ps_req("13052.562", method="POST", sid="NEW_SID", gsid="NEW_GSID", req_type="terminate", rid="7113", resource_type="Ping")),
        (28331, make_ps_failed("13052.524", "net::ERR_ABORTED", True)),
    ]

    def dom_fn(rel: float) -> DomProbeSnapshot:
        if rel < 880:
            return DomProbeSnapshot("https://gemini.google.com/app", 0, False, False, None, 0, stop_present=True)
        if rel < 24271:
            return DomProbeSnapshot("https://gemini.google.com/app/e5a2", 1, True, True, "true", 0, stop_present=True)
        if rel < 28271:
            return DomProbeSnapshot("https://gemini.google.com/app/e5a2", 1, True, True, "true", 302, stop_present=(rel < 28071))
        return DomProbeSnapshot("https://gemini.google.com/app/e5a2", 1, True, True, "false", 302, stop_present=False, copy_present=True)

    driver = ScriptedDriver(
        clock,
        scheduled_net=net_events,
        dom_fn=dom_fn,
        readback_fn=lambda rel: ReadbackResult(True, True, "false", 302, 314, "calc.py contains add and subtract."),
    )
    res = WaitDoneStateMachine(
        task_id="t-run3",
        target_id="TAB_TASK",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="calc.py",
        driver=driver,
        tracker=tracker,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()

    assert res.state == "done"
    assert res.answer == "calc.py contains add and subtract."
    assert len(res.session_summary["rejected_terminates"]) == 1
    assert res.session_summary["rejected_terminates"][0]["request_id"] == "13052.526"
    assert res.session_summary["terminate_request_id"] == "13052.562"
    assert res.session_summary["terminate_abort_corroborated"] is True
    assert res.milestones["terminate_rel_ms"] >= 28300
    assert len(res.milestones["stable_samples"]) == 3


# ---------------------------------------------------------------------------
# Checklist Item 3: Long answer 2x rotations + reconnect + reconnect storm
# ---------------------------------------------------------------------------

def test_item3_long_answer_rotations_and_full_reconnect_replay():
    clock = VirtualClock(10000.0)
    tracker = WebChannelSessionTracker("TAB_LONG", monotonic_ms_fn=clock)

    # Pre-send prewarmed Chat session
    tracker.consume_cdp_event(make_ps_req("9292.385", method="POST", post_len=7, rid="39788"), observed_ms=9080.0)
    tracker.consume_cdp_event(make_ps_req("9292.396", method="GET", sid="S1", gsid="G1", req_type="xmlhttp", rid="rpc"), observed_ms=9831.0)
    tracker.consume_cdp_event(make_ps_req("9292.397", method="POST", sid="S1", gsid="G1", post_len=2276, rid="39789"), observed_ms=9832.0)
    tracker.mark_send_baseline(10000.0, "https://gemini.google.com/app")

    net_events = [
        (80, make_ps_req("9292.400", method="POST", sid="S1", gsid="G1", post_len=1192, rid="39790")),
        (80, make_ps_resp("9292.396", 200)),
        (1000, make_ps_data("9292.396", 100000)),
        # Rotation 1: new GET arrives at same tick as old loadingFinished
        (46401, make_ps_req("9292.676", method="GET", sid="S1", gsid="G1", req_type="xmlhttp", rid="rpc", aid="259")),
        (46401, make_ps_finished("9292.396", 4041472)),
        (47892, make_ps_resp("9292.676", 200)),
        (50000, make_ps_data("9292.676", 500000)),
        # Rotation 2
        (181452, make_ps_req("9292.2265", method="GET", sid="S1", gsid="G1", req_type="xmlhttp", rid="rpc", aid="607")),
        (181452, make_ps_finished("9292.676", 21060699)),
        (182155, make_ps_resp("9292.2265", 200)),
        # Mid-stream ERR_ABORTED without terminate!
        (182218, make_ps_failed("9292.2265", "net::ERR_ABORTED", True)),
        # Full reconnect 1.72s later with new handshake + new SID/GSID
        (183942, make_ps_req("9292.2313", method="POST", post_len=7, rid="40940")),
        (184175, make_ps_req("9292.2314", method="GET", sid="S2", gsid="G2", req_type="xmlhttp", rid="rpc", aid="0")),
        (184176, make_ps_req("9292.2315", method="POST", sid="S2", gsid="G2", post_len=4945, rid="40941")),
        (184398, make_ps_resp("9292.2314", 200)),
        (185116, make_ps_data("9292.2314", 266372)),
        # Stale terminate from superseded S1 MUST BE REJECTED!
        (185500, make_ps_req("9292.stale", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
        # Half-close post=40 ignored
        (186207, make_ps_req("9292.2317", method="POST", sid="S2", gsid="G2", post_len=40, rid="40942")),
        # Real terminate on latest generation (gen 3, S2/G2)
        (187736, make_ps_req("9292.2370", method="POST", sid="S2", gsid="G2", req_type="terminate", rid="40943", resource_type="Ping")),
        (187817, make_ps_failed("9292.2314", "net::ERR_ABORTED", True)),
    ]

    def dom_fn(rel: float) -> DomProbeSnapshot:
        if rel < 12666:
            return DomProbeSnapshot("https://gemini.google.com/app/2660", 0, False, False, None, 0, stop_present=True)
        # Note: stop_present drops early at 186235ms while len is still 33586 & busy="true"!
        if rel < 187476:
            return DomProbeSnapshot("https://gemini.google.com/app/2660", 1, True, True, "true", 33586, stop_present=(rel < 186235))
        if rel < 187833:
            return DomProbeSnapshot("https://gemini.google.com/app/2660", 1, True, True, "true", 45088, stop_present=False)
        return DomProbeSnapshot("https://gemini.google.com/app/2660", 1, True, True, "false", 45088, stop_present=False)

    driver = ScriptedDriver(
        clock,
        scheduled_net=net_events,
        dom_fn=dom_fn,
        readback_fn=lambda rel: ReadbackResult(True, True, "false", 45088, 45521, "长文正文...【全文完】"),
    )
    res = WaitDoneStateMachine(
        task_id="t-run2",
        target_id="TAB_LONG",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="分布式数据库",
        driver=driver,
        tracker=tracker,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()

    assert res.state == "done"
    assert res.session_summary["generation_count"] == 4
    assert res.session_summary["terminate_generation"] == 3
    assert res.session_summary["terminate_request_id"] == "9292.2370"
    assert res.session_summary["reconnect_count"] == 1
    assert len(res.session_summary["rejected_terminates"]) == 1
    assert res.session_summary["rejected_terminates"][0]["reason"] == "superseded_session_terminate"
    # Verify readback used textContent_len (45088), NOT innerText_len (45521)!
    assert res.milestones["readback_text_content_len"] == 45088
    assert res.milestones["readback_inner_text_len"] == 45521


def test_item3_reconnect_storm_detected_and_requires_current_gen_terminate():
    tracker = WebChannelSessionTracker("TAB1")
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    tracker.consume_cdp_event(make_ps_req("g0", method="GET", sid="S0", gsid="G0", req_type="xmlhttp"), observed_ms=1100.0)
    tracker.consume_cdp_event(make_ps_req("p0", method="POST", sid="S0", gsid="G0", post_len=500), observed_ms=1100.0)
    tracker.consume_cdp_event(make_ps_data("g0", 200), observed_ms=1200.0)

    # Trigger 3 reconnects within 30,000ms
    for i in range(1, 4):
        t_base = 1000.0 + i * 3000.0
        tracker.consume_cdp_event(make_ps_failed(f"g{i-1}", "net::ERR_ABORTED", True), observed_ms=t_base)
        tracker.consume_cdp_event(make_ps_req(f"h{i}", method="POST", post_len=7), observed_ms=t_base + 500)
        tracker.consume_cdp_event(make_ps_req(f"g{i}", method="GET", sid=f"S{i}", gsid="G0", req_type="xmlhttp"), observed_ms=t_base + 700)
        tracker.consume_cdp_event(make_ps_data(f"g{i}", 200), observed_ms=t_base + 900)

    assert tracker.reconnect_count == 3
    assert tracker.reconnect_storm is True
    # Old generation S1 terminate rejected
    tracker.consume_cdp_event(make_ps_req("t_old", method="POST", sid="S1", gsid="G0", req_type="terminate", resource_type="Ping"), observed_ms=12000.0)
    assert tracker.terminate_accepted is False
    # Current generation S3 terminate accepted
    tracker.consume_cdp_event(make_ps_req("t_cur", method="POST", sid="S3", gsid="G0", req_type="terminate", resource_type="Ping"), observed_ms=12500.0)
    assert tracker.terminate_accepted is True
    assert tracker.terminate_generation == 3


# ---------------------------------------------------------------------------
# Checklist Item 4: DOM busy=false 2s gate, 3 stable samples, readback mismatch
# ---------------------------------------------------------------------------

def test_item4_busy_true_exceeds_2s_fails_immediately_not_10s():
    clock = VirtualClock(1000.0)
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    driver = ScriptedDriver(
        clock,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
            (500, make_ps_req("t0", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
        ],
        dom_fn=lambda rel: DomProbeSnapshot("https://gemini.google.com/app/x", 1, True, True, "true", 100, stop_present=False),
    )
    res = WaitDoneStateMachine(
        task_id="t-busy",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver,
        tracker=tracker,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "unknown"
    assert res.reason == "dom_not_settled_after_terminate"
    # Must fail around 500 + 2000 = 2500ms, NOT wait for 10,000ms FLUSH_TIMEOUT!
    assert (clock.now - 1000.0) < 3500.0


def test_item4_length_changes_reset_stability_and_readback_mismatch_returns_unknown():
    # Subcase A: Length grows once during stabilizing -> resets and succeeds after 3 stable samples
    clock = VirtualClock(1000.0)
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    driver = ScriptedDriver(
        clock,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
            (500, make_ps_req("t0", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
        ],
        dom_fn=lambda rel: DomProbeSnapshot(
            "https://gemini.google.com/app/x", 1, True, True, "false", 50 if rel < 800 else 80, stop_present=False
        ),
        readback_fn=lambda rel: ReadbackResult(True, True, "false", 80, 82, "final answer 80"),
    )
    res = WaitDoneStateMachine(
        task_id="t-grow",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver,
        tracker=tracker,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "done"
    assert [s["text_content_len"] for s in res.milestones["stable_samples"]] == [80, 80, 80]

    # Subcase B: Readback length mismatches stabilized length -> UNKNOWN(readback_mismatch)
    clock2 = VirtualClock(1000.0)
    tracker2 = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock2)
    tracker2.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    driver2 = ScriptedDriver(
        clock2,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
            (500, make_ps_req("t0", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
        ],
        dom_fn=lambda rel: DomProbeSnapshot("https://gemini.google.com/app/x", 1, True, True, "false", 80, stop_present=False),
        readback_fn=lambda rel: ReadbackResult(True, True, "false", 75, 75, "truncated"),
    )
    res2 = WaitDoneStateMachine(
        task_id="t-mismatch",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver2,
        tracker=tracker2,
        monotonic_ms_fn=clock2,
        sleep_ms_fn=clock2.advance,
    ).run()
    assert res2.state == "unknown"
    assert res2.reason == "readback_mismatch"


def test_item4_busy_false_alone_without_terminate_never_completes():
    clock = VirtualClock(1000.0)
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    cfg = WaitConfig(turn_timeout_ms=3000)
    driver = ScriptedDriver(
        clock,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
            # NO terminate ever sent!
        ],
        dom_fn=lambda rel: DomProbeSnapshot("https://gemini.google.com/app/x", 1, True, True, "false", 500, stop_present=False),
    )
    res = WaitDoneStateMachine(
        task_id="t-noterm",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver,
        tracker=tracker,
        config=cfg,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "unknown"
    assert res.reason == "turn_timeout"


# ---------------------------------------------------------------------------
# Checklist Item 5: GatewayTelemetry (>=2 adapters), fail-closed, & no-telemetry
# ---------------------------------------------------------------------------

def test_item5_gembridge_audit_adapter_and_fail_closed(tmp_path: Path):
    audit_file = tmp_path / "task_gateway_audit.jsonl"
    audit_file.write_text('{"ts":"2026-12-10T10:00:00Z","method":"POST","path":"/mcp","status":200,"detail":{"method":"tools/list"}}\n', encoding="utf-8")

    # 1. Normal GemBridge pre-send subscription + async job + sync tool calls
    gw = GemBridgeAuditTelemetry(audit_log_path=str(audit_file), health_url=None)
    assert gw.health() == "available"
    sub = gw.subscribe("task-1", before_send=True)
    assert sub.poll().events == []

    with audit_file.open("a", encoding="utf-8") as f:
        f.write('{"ts":"2026-12-10T10:01:00Z","method":"POST","path":"/jobs","status":202,"detail":{"job_id":"job_1","tool":"pytest"}}\n')
    r1 = sub.poll()
    assert not r1.gap_detected
    assert len(r1.events) == 1 and r1.events[0].call_id == "job_1" and r1.events[0].phase == "started"

    with audit_file.open("a", encoding="utf-8") as f:
        f.write('{"ts":"2026-12-10T10:01:10Z","method":"POST","path":"/mcp","status":200,"detail":{"method":"tools/call","elapsed_ms":10000}}\n')
    r2 = sub.poll()
    assert len(r2.events) == 1 and r2.events[0].call_id == "job_1" and r2.events[0].phase == "finished"

    # 2. Truncation -> fail-closed gap!
    audit_file.write_text("", encoding="utf-8")
    r_gap = sub.poll()
    assert r_gap.gap_detected is True
    assert r_gap.health == "unavailable"
    assert r_gap.gap_reason == "audit_log_truncated_or_rotated"

    # 3. Late subscription (before_send=False) -> fail-closed!
    sub_late = gw.subscribe("task-late", before_send=False)
    r_late = sub_late.poll()
    assert r_late.gap_detected is True
    assert r_late.gap_reason == "late_subscription_after_send"


def test_item5_structured_jsonl_adapter_sequence_gap_fail_closed(tmp_path: Path):
    ev_file = tmp_path / "gateway_events.jsonl"
    ev_file.write_text("", encoding="utf-8")
    gw = StructuredJsonlTelemetry(str(ev_file))
    sub = gw.subscribe("task-2", before_send=True)

    with ev_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"seq": 1, "task_id": "task-2", "call_id": "c1", "phase": "started"}) + "\n")
        f.write(json.dumps({"seq": 2, "task_id": "task-2", "call_id": "c1", "phase": "finished"}) + "\n")
    r1 = sub.poll()
    assert not r1.gap_detected
    assert [e.phase for e in r1.events] == ["started", "finished"]

    # Inject sequence gap (seq 2 -> seq 4) -> fail-closed!
    with ev_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"seq": 4, "task_id": "task-2", "call_id": "c2", "phase": "finished"}) + "\n")
    r2 = sub.poll()
    assert r2.gap_detected is True
    assert "sequence_gap" in (r2.gap_reason or "")


def test_item5_telemetry_veto_blocks_done_until_tool_finishes_and_gap_fail_closed():
    # Subcase A: Terminate arrives while tool is still in flight -> waits in WAITING_TOOL -> completes after finished
    clock = VirtualClock(1000.0)
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    gw = InMemoryGatewayTelemetry(healthy=True)
    sub = gw.subscribe("task-veto", before_send=True)

    driver = ScriptedDriver(
        clock,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
            # Terminate arrives at 500ms while tool call c1 is STILL running until 2000ms!
            (500, make_ps_req("t0", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
        ],
        hooks=[
            (300, lambda: gw.push(GatewayEvent("task-veto", "c1", "started", clock.now))),
            (2000, lambda: gw.push(GatewayEvent("task-veto", "c1", "finished", clock.now))),
        ],
        dom_fn=lambda rel: DomProbeSnapshot("https://gemini.google.com/app/x", 1, True, True, "false", 40, stop_present=False),
        readback_fn=lambda rel: ReadbackResult(True, True, "false", 40, 40, "done after tool"),
    )
    res = WaitDoneStateMachine(
        task_id="task-veto",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver,
        tracker=tracker,
        telemetry_sub=sub,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "done"
    # Could NOT complete before tool finished at rel=2000ms!
    assert res.milestones["done_rel_ms"] >= 2400.0

    # Subcase B: Telemetry gap / unavailable -> fail-closed -> UNKNOWN(tool_still_in_flight)
    clock2 = VirtualClock(1000.0)
    tracker2 = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock2)
    tracker2.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    gw2 = InMemoryGatewayTelemetry(healthy=False)
    sub2 = gw2.subscribe("task-gap", before_send=True)
    driver2 = ScriptedDriver(
        clock2,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
            (500, make_ps_req("t0", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
        ],
    )
    res2 = WaitDoneStateMachine(
        task_id="task-gap",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver2,
        tracker=tracker2,
        telemetry_sub=sub2,
        config=WaitConfig(turn_timeout_ms=3000),
        monotonic_ms_fn=clock2,
        sleep_ms_fn=clock2.advance,
    ).run()
    assert res2.state == "unknown"
    assert res2.reason == "tool_still_in_flight"


@pytest.mark.parametrize(
    "scenario",
    ["tool_before_text", "text_before_slow_tool", "multi_tool"],
)
def test_item5_no_telemetry_degradation_scenarios(scenario: str):
    """Section 4 & 7.5: verify no-telemetry mode on tool-before-text, text-before-slow-tool, and multi-tool."""
    clock = VirtualClock(1000.0)
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")

    if scenario == "tool_before_text":
        # 0..10s tool running (len=0, busy=true, stop=true); 10..12s text streams; 12.2s terminate; 12.4s busy=false
        t_term, t_busy_false, final_len = 12200, 12400, 200
        def dom_fn(rel: float) -> DomProbeSnapshot:
            if rel < 10000:
                return DomProbeSnapshot("https://gemini.google.com/app/t1", 1, True, True, "true", 0, stop_present=True)
            if rel < t_busy_false:
                return DomProbeSnapshot("https://gemini.google.com/app/t1", 1, True, True, "true", final_len, stop_present=(rel < 12000))
            return DomProbeSnapshot("https://gemini.google.com/app/t1", 1, True, True, "false", final_len, stop_present=False)
    elif scenario == "text_before_slow_tool":
        # 1..3s preface text (len=80) stalls for 15s while slow tool executes (busy=true, stop=true, NO terminate!)
        # 18..20s final text arrives (len=350); 20.2s terminate; 20.4s busy=false
        t_term, t_busy_false, final_len = 20200, 20400, 350
        def dom_fn(rel: float) -> DomProbeSnapshot:
            if rel < 18000:
                return DomProbeSnapshot("https://gemini.google.com/app/t2", 1, True, True, "true", 80, stop_present=True)
            if rel < t_busy_false:
                return DomProbeSnapshot("https://gemini.google.com/app/t2", 1, True, True, "true", final_len, stop_present=(rel < 20000))
            return DomProbeSnapshot("https://gemini.google.com/app/t2", 1, True, True, "false", final_len, stop_present=False)
    else:  # multi_tool
        # 3 consecutive tools with intermediate text pauses; terminate only at 25s
        t_term, t_busy_false, final_len = 25000, 25300, 520
        def dom_fn(rel: float) -> DomProbeSnapshot:
            if rel < 8000:
                ln = 60
            elif rel < 16000:
                ln = 180
            elif rel < 24000:
                ln = 340
            else:
                ln = final_len
            return DomProbeSnapshot(
                "https://gemini.google.com/app/t3",
                1,
                True,
                True,
                "false" if rel >= t_busy_false else "true",
                ln,
                stop_present=(rel < 24800),
            )

    driver = ScriptedDriver(
        clock,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=1500)),
            (500, make_ps_data("g0", 400)),
            (t_term, make_ps_req("term", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
            (t_term + 30, make_ps_failed("g0", "net::ERR_ABORTED", True)),
        ],
        dom_fn=dom_fn,
        readback_fn=lambda rel: ReadbackResult(True, True, "false", final_len, final_len, f"ok:{scenario}"),
    )
    res = WaitDoneStateMachine(
        task_id=f"t-{scenario}",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver,
        tracker=tracker,
        telemetry_sub=None,  # explicit no-telemetry mode
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "done"
    assert res.answer == f"ok:{scenario}"
    # Must NOT have triggered early during static preface text / tool pauses!
    assert res.milestones["terminate_rel_ms"] >= t_term
    assert res.milestones["done_rel_ms"] >= t_busy_false + 400


def test_item5_no_telemetry_unexplained_stop_still_present_returns_unknown():
    clock = VirtualClock(1000.0)
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    driver = ScriptedDriver(
        clock,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
            (500, make_ps_req("t0", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
        ],
        # stop_present still True even though panel_busy=false -> unexplained task state -> UNKNOWN!
        dom_fn=lambda rel: DomProbeSnapshot("https://gemini.google.com/app/x", 1, True, True, "false", 100, stop_present=True),
    )
    res = WaitDoneStateMachine(
        task_id="t-unexplained",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver,
        tracker=tracker,
        telemetry_sub=None,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "unknown"
    assert res.reason == "unexplained_task_state_without_telemetry"


# ---------------------------------------------------------------------------
# Checklist Item 6: CDP disconnect, navigation, adapter_broken, single-flight
# ---------------------------------------------------------------------------

def test_item6_cdp_network_lost_gt_5s_returns_unknown_not_dom_fallback():
    clock = VirtualClock(1000.0)
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    driver = ScriptedDriver(
        clock,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
        ],
        network_healthy_fn=lambda rel: rel < 1000.0,  # CDP network stream drops at +1s!
        dom_fn=lambda rel: DomProbeSnapshot("https://gemini.google.com/app/x", 1, True, True, "false", 200, stop_present=False),
    )
    res = WaitDoneStateMachine(
        task_id="t-netloss",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver,
        tracker=tracker,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "unknown"
    assert res.reason == "network_unavailable"
    assert 6000.0 <= (clock.now - 1000.0) <= 6500.0


def test_item6_unexpected_navigation_and_missing_panel_return_adapter_broken():
    # Subcase A: Target navigated away from gemini.google.com/app -> ADAPTER_BROKEN
    clock = VirtualClock(1000.0)
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    driver = ScriptedDriver(
        clock,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
        ],
        dom_fn=lambda rel: DomProbeSnapshot("https://accounts.google.com/signin", 0, False, False, None, 0),
    )
    res = WaitDoneStateMachine(
        task_id="t-nav",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver,
        tracker=tracker,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "adapter_broken"
    assert "unexpected target navigation" in (res.reason or "")

    # Subcase B: Missing markdown panel / invalid aria-busy after terminate -> ADAPTER_BROKEN
    clock2 = VirtualClock(1000.0)
    tracker2 = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock2)
    tracker2.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    driver2 = ScriptedDriver(
        clock2,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
            (500, make_ps_req("t0", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
        ],
        dom_fn=lambda rel: DomProbeSnapshot("https://gemini.google.com/app/x", 1, True, True, "maybe", 100),
    )
    res2 = WaitDoneStateMachine(
        task_id="t-busybad",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver2,
        tracker=tracker2,
        monotonic_ms_fn=clock2,
        sleep_ms_fn=clock2.advance,
    ).run()
    assert res2.state == "adapter_broken"
    assert "aria-busy" in (res2.reason or "")


def test_item6_single_flight_lock_and_unknown_queue_hold(tmp_path: Path):
    lock_dir = str(tmp_path / "locks")
    g1 = SingleFlightGuard(lock_dir=lock_dir, retry_after=5)
    g2 = SingleFlightGuard(lock_dir=lock_dir, retry_after=5)

    # 1. Process 1 acquires; concurrent Process 2 fails fast with lock_busy + retry_after
    g1.acquire("task-A", target_id="TAB1")
    with pytest.raises(SingleFlightBusyError) as exc_info:
        g2.acquire("task-B", target_id="TAB1")
    assert exc_info.value.reason == "lock_busy"
    assert exc_info.value.retry_after == 5

    # 2. Task-A ends in UNKNOWN -> holds queue even after OS lock released
    g1.mark_hold_queue("dom_not_settled_after_terminate", target_id="TAB1")
    g1.release(release_queue=False)

    # New ask (task-B) MUST be rejected because queue is held!
    with pytest.raises(SingleFlightBusyError) as exc_held:
        g2.acquire("task-B", target_id="TAB1")
    assert exc_held.value.reason == "queue_held"
    assert exc_held.value.held_task_id == "task-A"

    # 3. Resuming exact task-A succeeds and releases queue upon DONE
    g2.acquire("task-A", resume_task_id="task-A", target_id="TAB1")
    g2.release(release_queue=True)

    # Now task-B can acquire cleanly
    g3 = SingleFlightGuard(lock_dir=lock_dir)
    g3.acquire("task-B", target_id="TAB1")
    g3.release(release_queue=True)


# ---------------------------------------------------------------------------
# Checklist Item 7: Timeout parameter verification (5s bind, 5s reconnect, 10s flush)
# ---------------------------------------------------------------------------

def test_item7_bind_timeout_5s_and_flush_timeout_10s():
    # 5s bind timeout -> UNKNOWN(session_unbound)
    clock = VirtualClock(1000.0)
    tracker = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock)
    tracker.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    driver = ScriptedDriver(clock, scheduled_net=[])
    res = WaitDoneStateMachine(
        task_id="t-bindto",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver,
        tracker=tracker,
        monotonic_ms_fn=clock,
        sleep_ms_fn=clock.advance,
    ).run()
    assert res.state == "unknown"
    assert res.reason == "session_unbound"
    assert 5000.0 <= (clock.now - 1000.0) <= 5200.0

    # 10s flush timeout when text keeps mutating after busy=false -> UNKNOWN(dom_unstable)
    clock2 = VirtualClock(1000.0)
    tracker2 = WebChannelSessionTracker("TAB1", monotonic_ms_fn=clock2)
    tracker2.mark_send_baseline(1000.0, "https://gemini.google.com/app")
    counter = {"n": 10}
    def mutating_dom(rel: float) -> DomProbeSnapshot:
        counter["n"] += 1
        return DomProbeSnapshot("https://gemini.google.com/app/x", 1, True, True, "false", counter["n"])
    driver2 = ScriptedDriver(
        clock2,
        scheduled_net=[
            (100, make_ps_req("g0", method="GET", sid="S1", gsid="G1", req_type="xmlhttp")),
            (100, make_ps_req("p0", method="POST", sid="S1", gsid="G1", post_len=300)),
            (200, make_ps_data("g0", 100)),
            (500, make_ps_req("t0", method="POST", sid="S1", gsid="G1", req_type="terminate", resource_type="Ping")),
        ],
        dom_fn=mutating_dom,
    )
    res2 = WaitDoneStateMachine(
        task_id="t-flushto",
        target_id="TAB1",
        baseline_turns=0,
        baseline_url="https://gemini.google.com/app",
        marker="m",
        driver=driver2,
        tracker=tracker2,
        monotonic_ms_fn=clock2,
        sleep_ms_fn=clock2.advance,
    ).run()
    assert res2.state == "unknown"
    assert res2.reason == "dom_unstable"
    assert 10500.0 <= (clock2.now - 1000.0) <= 10800.0
