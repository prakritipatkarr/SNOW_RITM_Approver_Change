"""
Flask backend — RITM Approver Change (Webhook-First Architecture)
=================================================================
TRIGGERING MECHANISM
  Primary  : ServiceNow Business Rule fires POST /webhook/incident
             immediately on INSERT/UPDATE — zero polling delay.
  Fallback : Background poller re-checks every POLL_INTERVAL_SEC
             seconds as a safety net for missed webhooks.

CONCURRENCY
  All incoming incidents are pushed onto a thread-safe work queue.
  A single worker thread dequeues and processes them one-by-one,
  so 30 simultaneous webhooks won't collide with each other.

RITM APPROVAL SCENARIOS (handled inside _process_one)
  1. No sysapproval_approver records exist
       → "This RITM does not require approval" note & resolve
  2. Approval records exist but approver field is blank/empty
       → "No approver was set — assigning requested approver" + change
  3. Normal case — approver already set
       → Change approver to requested user + verify + resolve

SERVICENOW BUSINESS RULE SETUP (one-time, admin)
  Table  : incident
  When   : after  Insert / Update
  Filter : short_description CONTAINS approver
  Script :
    (function(){
        var payload = {
            sys_id           : current.sys_id.toString(),
            number           : current.number.toString(),
            short_description: current.short_description.toString(),
            description      : current.description.toString(),
            state            : current.state.toString()
        };
        var r = new RESTMessage('RITM Approver Webhook','post');
        r.setStringParameterNoEscape('body', JSON.stringify(payload));
        r.executeAsync();   // non-blocking — won't slow down the save
    })();

  REST Message setup in ServiceNow:
    Name         : RITM Approver Webhook
    Endpoint     : http://<your-flask-host>:5000/webhook/incident
    Method       : POST
    Content-Type : application/json
"""

import os
import queue
import threading
import json
import time
import re
import importlib.util
from datetime import datetime, timezone
from flask import Flask, render_template, request, jsonify, Response, stream_with_context
from flask_cors import CORS
import google.generativeai as genai
from dotenv import load_dotenv

load_dotenv()  # Load environment variables from .env file

# ── Load ritm.py module ──────────────────────────────────────────────────────
RITM_PATH = os.path.join(os.path.expanduser("~"), "OneDrive", "Desktop", "New folder", "ritm.py")
spec = importlib.util.spec_from_file_location("ritm", RITM_PATH)
RITM_MODULE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(RITM_MODULE)

app = Flask(__name__)
CORS(app)  # Allow cross-origin requests from ServiceNow browser to your local ngrok

# ── Shared log queue (SSE broadcast) ────────────────────────────────────────
log_queue   = queue.Queue()

# ── Work queue — incidents waiting to be processed ──────────────────────────
work_queue  = queue.Queue()   # items: incident dicts

# ── State ────────────────────────────────────────────────────────────────────
PROCESSED_FILE = "processed_ids.json"

def load_processed():
    if os.path.exists(PROCESSED_FILE):
        try:
            with open(PROCESSED_FILE, "r") as f:
                data = json.load(f)
                if isinstance(data, list):
                    return {sys_id: "" for sys_id in data}
                return data
        except:
            return {}
    return {}

def save_processed(ids_dict):
    try:
        with open(PROCESSED_FILE, "w") as f:
            json.dump(ids_dict, f)
    except Exception as e:
        print(f"Error saving processed ids: {e}")

processed_ids   = load_processed()       # sys_ids -> fingerprint string
is_processing   = False       # True while worker is busy
poller_enabled  = True        # pause/resume the fallback poller
last_poll_time  = None
next_poll_in    = 0
queue_depth     = 0           # how many incidents are in the work queue

# ── Patch ritm.py's log so it streams to the browser ────────────────────────
def _make_log_entry(msg, level="INFO"):
    icons = {"INFO": "ℹ️", "OK": "✅", "WARN": "⚠️", "ERR": "❌", "STEP": "🔷"}
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    return {"ts": ts, "level": level, "icon": icons.get(level, ""), "msg": msg}

def emit_log(msg, level="INFO"):
    entry = _make_log_entry(msg, level)
    print(f"[{entry['ts']}] {entry['icon']} {msg}")
    log_queue.put(entry)

RITM_MODULE.log = lambda msg, level="INFO": (
    log_queue.put(_make_log_entry(msg, level)) or
    print(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}")
)


# ═══════════════════════════════════════════════════════════════════════════
#  CORE PROCESSING LOGIC
# ═══════════════════════════════════════════════════════════════════════════

def _classify_approvals(approval_records):
    """
    Classify the approval situation for a RITM.

    Returns one of:
      "no_approvals"   — no sysapproval_approver rows exist
      "no_approver"    — rows exist but approver field is blank/None
      "has_approver"   — at least one row has an approver set
    """
    if not approval_records:
        return "no_approvals"

    for rec in approval_records:
        approver_field = rec.get("approver", {})
        approver_val   = RITM_MODULE._value(approver_field)
        if approver_val:
            return "has_approver"

    return "no_approver"


def _process_one(incident):
    """
    Full end-to-end processing for a single incident.
    Handles all three RITM approval scenarios.
    """
    global is_processing
    is_processing = True

    inc_sys_id  = incident.get("sys_id", "")
    inc_number  = incident.get("number", "?")
    short_desc  = incident.get("short_description", "")
    description = incident.get("description", "")

    try:
        emit_log("═" * 55, "INFO")
        emit_log(f"[TRIGGERED] Processing {inc_number}", "STEP")
        emit_log(f"Short description: {short_desc}", "INFO")

        # ── Step 1: Extract RITM + approver from description ──────────────
        ritm_number, new_approver_id, missing = \
            RITM_MODULE.extract_ritm_and_approver(short_desc, description)
        emit_log(f"Extracted → RITM: {ritm_number} | Approver: {new_approver_id}", "INFO")

        if missing:
            note = (
                "Hi, to process your approver change request the following "
                "information is required:\n"
                + "\n".join(f"  - {m}" for m in missing)
                + "\n\nPlease update this incident with the missing details."
                + "\nPreferred format: 'Please update approver for RITM0010010 to admin'"
            )
            RITM_MODULE.add_error_note(inc_sys_id, inc_number, note)
            emit_log(f"Missing fields {missing} — asked user for more info", "WARN")
            return

        # ── Step 2: Look up RITM ──────────────────────────────────────────
        ritm = RITM_MODULE.get_ritm(ritm_number)
        if not ritm:
            RITM_MODULE.add_error_note(
                inc_sys_id, inc_number,
                f"RITM {ritm_number} was not found in sc_req_item. "
                f"Please verify the RITM number and update this incident."
            )
            return

        # ── Step 3: Look up requested approver user ───────────────────────
        user = RITM_MODULE.get_user(new_approver_id)
        if not user:
            RITM_MODULE.add_error_note(
                inc_sys_id, inc_number,
                f"User '{new_approver_id}' does not exist. "
                f"Please choose another valid existing and active approver "
                f"and update this incident."
            )
            return
            
        is_active = str(user.get("active", "")).lower()
        if is_active in ["false", "0"]:
            RITM_MODULE.add_error_note(
                inc_sys_id, inc_number,
                f"User '{new_approver_id}' is inactive. "
                f"Please choose another valid active approver "
                f"and update this incident."
            )
            return

        # ── Step 4: Fetch approval records ────────────────────────────────
        approvals  = RITM_MODULE.get_approvals(ritm)
        situation  = _classify_approvals(approvals)

        # ── Step 5: Handle each scenario ─────────────────────────────────

        if situation == "no_approvals":
            # ─── Scenario A: RITM does not require approval ───────────────
            emit_log(
                f"No approval records found for {ritm_number}. "
                f"This RITM does not require an approver.", "WARN"
            )
            note = (
                f"Automated check for {inc_number}:\n\n"
                f"RITM {ritm_number} (parent REQ: {ritm.get('_req_number','N/A')}) "
                f"does not have any approval records in sysapproval_approver.\n\n"
                f"This means the RITM does not currently require an approver — "
                f"no approval workflow is attached to this request type.\n\n"
                f"If an approver should be required, please contact your ServiceNow "
                f"administrator to update the catalog item approval policy."
            )
            _resolve_with_note(inc_sys_id, inc_number, ritm_number,
                               ritm.get("_req_number", "N/A"), user, note,
                               success=False, reason="no_approval_required")
            method_used = "No approval required (zero approval records)"

        elif situation == "no_approver":
            # ─── Scenario B: Approval row exists but approver is blank ────
            emit_log(
                f"Approval record exists for {ritm_number} but no approver is set. "
                f"Assigning requested approver: {user.get('name','')} ({user.get('user_name','')})",
                "WARN"
            )
            success, method_used = RITM_MODULE.change_approver(ritm, approvals, user)
            verified = RITM_MODULE.verify_approver_change(ritm, user["sys_id"]) if success else False

            note_extra = (
                f"\nNote: The approval record existed but had no approver assigned. "
                f"The requested approver ({user.get('name','')} / {user.get('user_name','')}) "
                f"has been set as the approver."
            )
            _resolve_standard(
                inc_sys_id, inc_number, ritm_number,
                ritm.get("_req_number", "N/A"), user,
                method_used, verified, note_extra=note_extra
            )

        else:
            # ─── Scenario C: Normal case — change existing approver ──────────
            emit_log(f"Changing approver for {ritm_number}...", "STEP")
            success, method_used = RITM_MODULE.change_approver(ritm, approvals, user)
            verified = RITM_MODULE.verify_approver_change(ritm, user["sys_id"]) if success else False
            _resolve_standard(
                inc_sys_id, inc_number, ritm_number,
                ritm.get("_req_number", "N/A"), user, method_used, verified
            )

        # ── Step 6: KB article ────────────────────────────────────────────
        RITM_MODULE.ensure_kb_article()
        
        # ── Step 7: Finish ────────────────────────────────────────────────
        emit_log(f"Incident {inc_number} fully processed ✅", "OK")

    except Exception as exc:
        emit_log(f"Unhandled error processing {inc_number}: {exc}", "ERR")
    finally:
        is_processing = False
        log_queue.put({"done": True})
        emit_log("═" * 55, "INFO")


def _resolve_standard(inc_sys_id, inc_number, ritm_number, req_number,
                       user, method_used, verified, note_extra=""):
    RITM_MODULE.resolve_incident(
        inc_sys_id, inc_number, ritm_number, req_number, user, method_used, verified
    )
    if note_extra:
        RITM_MODULE._patch("incident", inc_sys_id, {"work_notes": note_extra})


def _resolve_with_note(inc_sys_id, inc_number, ritm_number, req_number,
                        user, note, success, reason):
    """Resolve/note an incident where a normal approver change wasn't needed/possible."""
    ts = datetime.now(timezone.utc).isoformat()
    resolution = (
        f"AUTOMATED RESOLUTION — AI Workflow\n"
        f"{'═' * 40}\n"
        f"Incident    : {inc_number}\n"
        f"Resolved At : {ts}\n"
        f"Resolved By : Python Automated Script\n\n"
        f"─── OUTCOME ───────────────────────────\n"
        f"{note}\n"
        f"{'═' * 40}"
    )
    payload = {
        "state":       "6",
        "close_code":  "Solved (Permanently)",
        "close_notes": resolution,
        "work_notes":  f"[AUTO] {reason.replace('_', ' ').title()} — {ritm_number}"
    }
    RITM_MODULE._patch("incident", inc_sys_id, payload)
    emit_log(f"Incident {inc_number} resolved ({reason})", "OK")


# ═══════════════════════════════════════════════════════════════════════════
#  WORK QUEUE WORKER
# ═══════════════════════════════════════════════════════════════════════════

def _worker_loop():
    """
    Dedicated worker thread.
    Dequeues incidents one-by-one from work_queue and processes them.
    Handles burst: if 30 webhooks arrive at once they queue up safely.
    """
    global queue_depth
    emit_log("Worker thread started — waiting for incidents...", "OK")
    while True:
        try:
            incident = work_queue.get(timeout=5)
            queue_depth = work_queue.qsize()
            inc_num = incident.get("number", "?")
            emit_log(f"Dequeued {inc_num} (queue depth now: {queue_depth})", "INFO")
            _process_one(incident)
            work_queue.task_done()
            queue_depth = work_queue.qsize()
        except queue.Empty:
            pass  # nothing to do, keep looping


def _enqueue(incident, force=False):
    """Add an incident to the work queue if it hasn't already been processed recently with the same state."""
    sys_id = incident.get("sys_id", "")
    short_desc = incident.get("short_description", "")
    state = incident.get("state", "")
    
    if not sys_id:
        emit_log("Ignoring incident with no sys_id", "WARN")
        return False

    # Create a fingerprint from short_description and state to detect genuine updates
    fingerprint = f"{str(short_desc).strip()}::{str(state).strip()}".lower()

    if sys_id in processed_ids and not force:
        if processed_ids[sys_id] == fingerprint:
            emit_log(f"Duplicate suppressed: {incident.get('number','?')} already processed in current state", "INFO")
            return False
        else:
            emit_log(f"Update detected for {incident.get('number','?')}, will re-process", "WARN")

    processed_ids[sys_id] = fingerprint
    save_processed(processed_ids)
    work_queue.put(incident)
    emit_log(
        f"Queued {incident.get('number','?')} "
        f"(queue depth: {work_queue.qsize()})", "STEP"
    )
    return True


# ═══════════════════════════════════════════════════════════════════════════
#  FALLBACK POLLER (safety net)
# ═══════════════════════════════════════════════════════════════════════════

def _poller_loop():
    """
    Runs every POLL_INTERVAL_SEC seconds as a safety net.
    Picks up any incidents that were missed by the webhook
    (e.g. network hiccup, ServiceNow restart).
    """
    global last_poll_time, next_poll_in
    interval = getattr(RITM_MODULE, "POLL_INTERVAL_SEC", 60)
    emit_log(f"Fallback poller started (interval: {interval}s)", "INFO")

    while True:
        if poller_enabled:
            last_poll_time = datetime.now(timezone.utc)
            try:
                incidents = RITM_MODULE.get_latest_incidents(limit=50)
                new_ones = []
                for i in incidents:
                    sid = i.get("sys_id")
                    if sid:
                        fp = f"{str(i.get('short_description', '')).strip()}::{str(i.get('state', '')).strip()}".lower()
                        if sid not in processed_ids or processed_ids[sid] != fp:
                            new_ones.append(i)
                if new_ones:
                    emit_log(f"Fallback poller found {len(new_ones)} unprocessed incident(s)", "WARN")
                    for inc in new_ones:
                        _enqueue(inc)
                else:
                    emit_log("Fallback poller: no unprocessed incidents found", "INFO")
            except Exception as exc:
                emit_log(f"Fallback poller error: {exc}", "ERR")

            for remaining in range(interval, 0, -1):
                next_poll_in = remaining
                time.sleep(1)
                if not poller_enabled:
                    break
            next_poll_in = 0
        else:
            time.sleep(5)


# ═══════════════════════════════════════════════════════════════════════════
#  FLASK ROUTES
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    return render_template("index.html",
                           instance=RITM_MODULE.INSTANCE,
                           username=RITM_MODULE.USERNAME,
                           rest_path=RITM_MODULE.SCRIPTED_REST_PATH)


@app.route("/api/config")
def get_config():
    return jsonify({
        "instance":           RITM_MODULE.INSTANCE,
        "username":           RITM_MODULE.USERNAME,
        "scripted_rest_path": RITM_MODULE.SCRIPTED_REST_PATH,
        "poll_interval":      RITM_MODULE.POLL_INTERVAL_SEC
    })


# ── AI SUGGESTION ENDPOINT ───────────────────────────────────────────────────
@app.route("/api/ai_suggest", methods=["POST"])
def ai_suggest():
    """
    Called by ServiceNow onLoad Client Script as user types.
    Analyzes intent via Google Gemini and returns a tailored suggestion.
    """
    data = request.get_json(silent=True) or {}
    text = data.get("text", "").strip()

    if len(text) < 3:
        return jsonify({"suggestion": ""})

    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        return jsonify({"suggestion": "💡 [AI Disabled] Set GEMINI_API_KEY environment variable in your Python host to enable AI intent detection."})

    try:
        genai.configure(api_key=api_key)
        # Using Gemini 1.5 Flash for high speed autocomplete
        model = genai.GenerativeModel("gemini-1.5-flash") 
        
        prompt = f"""
        You are a smart IT ServiceNow autocomplete assistant.
        The user is typing an incident short description and may have poor grammar or typos.
        Analyze their partial or complete sentence: "{text}"
        
        Based on the intent, reply with exactly ONE short suggestion starting with "💡 AI Suggestion: " telling them what details they need to provide.
        Rules:
        - If intent is RITM approver change: "💡 AI Suggestion: To automatically update an approver, use the format: 'Please update approver for RITMXXXXXXX to [username]'"
        - If intent is adding to assignment group (e.g., 'pl add me to team'): "💡 AI Suggestion: Please provide the exact Assignment Group name and the User ID(s) to be added."
        - If intent is removing from assignment group: "💡 AI Suggestion: Please provide the exact Assignment Group name and the User ID(s) to be removed."
        - If intent is lost access/cannot see form/table/dashboard: "💡 AI Suggestion: Please specify the exact URL/Name of the form/dashboard and your current roles."
        - If intent is login/eServices issue: "💡 AI Suggestion: Have you tried clearing your browser cache or using Incognito mode?"
        - If it's a general stuck RITM: "💡 AI Suggestion: Provide the RITM number and verify if approvals are pending."
        - If intent is update user information like phone number/roles: "💡 AI Suggestion: Please provide the User ID and exactly what fields need updating."
        - If the text is too short or doesn't match any obvious IT issue, return the string "NONE". Do not guess if you are not sure.
        """
        
        response = model.generate_content(
            prompt,
            generation_config=genai.types.GenerationConfig(temperature=0.0)
        )
        ai_reply = response.text.strip()
        
        if ai_reply == "NONE" or not ai_reply.startswith("💡"):
            return jsonify({"suggestion": ""})
            
        return jsonify({"suggestion": ai_reply})
        
    except Exception as e:
        emit_log(f"AI Suggestion Error: {e}", "ERR")
        return jsonify({"suggestion": ""})


# ── PRIMARY TRIGGER: ServiceNow Business Rule fires this immediately ─────────
@app.route("/webhook/incident", methods=["POST"])
def webhook_incident():
    """
    Called by a ServiceNow Business Rule the moment an incident is
    inserted or updated.  Zero polling delay.
    Supports both JSON body and raw form payload.
    """
    try:
        data = request.get_json(silent=True) or {}

        # ServiceNow sometimes sends the body as a string parameter
        if not data and request.form.get("body"):
            data = json.loads(request.form.get("body"))

        if not data:
            return jsonify({"error": "Empty payload"}), 400

        incident = {
            "sys_id":            data.get("sys_id", ""),
            "number":            data.get("number", ""),
            "short_description": data.get("short_description", ""),
            "description":       data.get("description", ""),
            "state":             data.get("state", ""),
        }

        if not incident["sys_id"]:
            return jsonify({"error": "sys_id required"}), 400

        queued = _enqueue(incident)
        emit_log(
            f"Webhook received: {incident['number']} "
            f"({'queued' if queued else 'duplicate, skipped'})", "STEP"
        )
        return jsonify({"status": "queued" if queued else "duplicate"}), 200

    except Exception as exc:
        emit_log(f"Webhook error: {exc}", "ERR")
        return jsonify({"error": str(exc)}), 500


# ── MANUAL OVERRIDE: trigger from the UI ────────────────────────────────────
@app.route("/api/process", methods=["POST"])
def process():
    """Manual override — trigger processing from the UI dashboard."""
    data       = request.json or {}
    inc_number = data.get("inc_number", "").strip()
    mode       = data.get("mode", "latest")

    def _go():
        try:
            emit_log("═" * 55, "INFO")
            if mode == "latest":
                emit_log("Manual override: fetching latest open incident...", "STEP")
                incidents = RITM_MODULE.get_latest_incidents(limit=1)
                if not incidents:
                    emit_log("No open approver-change incidents found.", "WARN")
                    return
                incident = incidents[0]
            else:
                emit_log(f"Manual override: looking up {inc_number}...", "STEP")
                incident = RITM_MODULE.get_incident_by_number(inc_number)
                if not incident:
                    emit_log(f"Incident '{inc_number}' not found.", "ERR")
                    return

            _enqueue(incident, force=True)
        except Exception as exc:
            emit_log(f"Manual override error: {exc}", "ERR")

    threading.Thread(target=_go, daemon=True).start()
    return jsonify({"status": "queued"})


# ── INCIDENTS LIST ────────────────────────────────────────────────────────────
@app.route("/api/incidents")
def get_incidents():
    try:
        incidents = RITM_MODULE.get_latest_incidents(limit=10)
        result = []
        for inc in incidents:
            created = inc.get("sys_created_on", "")
            if isinstance(created, dict):
                created = created.get("display_value", "")
            result.append({
                "sys_id":            inc.get("sys_id", ""),
                "number":            inc.get("number", ""),
                "short_description": inc.get("short_description", ""),
                "state":             inc.get("state", ""),
                "created":           created,
                "processed":         inc.get("sys_id") in processed_ids
            })
        return jsonify({"incidents": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/incident/<inc_number>")
def get_incident(inc_number):
    try:
        inc = RITM_MODULE.get_incident_by_number(inc_number)
        if inc:
            return jsonify({"incident": inc})
        return jsonify({"error": "Incident not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── SSE LOG STREAM ───────────────────────────────────────────────────────────
@app.route("/api/logs")
def stream_logs():
    """Persistent Server-Sent Events stream — always open, reconnects automatically."""
    def generate():
        yield 'data: {"connected": true}\n\n'
        while True:
            try:
                entry = log_queue.get(timeout=30)
                yield f"data: {json.dumps(entry)}\n\n"
                # Don't close on 'done' — stay open for the next incident
            except queue.Empty:
                yield 'data: {"heartbeat": true}\n\n'

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    )


# ── STATUS ────────────────────────────────────────────────────────────────────
@app.route("/api/status")
def status():
    return jsonify({
        "processing":      is_processing,
        "queue_depth":     work_queue.qsize(),
        "poller_enabled":  poller_enabled,
        "last_poll":       last_poll_time.isoformat() if last_poll_time else None,
        "next_poll_in":    next_poll_in,
        "processed_count": len(processed_ids)
    })


@app.route("/api/poller/pause", methods=["POST"])
def pause_poller():
    global poller_enabled
    poller_enabled = False
    emit_log("Fallback poller paused by user.", "WARN")
    return jsonify({"poller_enabled": False})


@app.route("/api/poller/resume", methods=["POST"])
def resume_poller():
    global poller_enabled
    poller_enabled = True
    emit_log("Fallback poller resumed.", "OK")
    return jsonify({"poller_enabled": True})


@app.route("/api/poller/reset", methods=["POST"])
def reset_processed():
    processed_ids.clear()
    save_processed(processed_ids)
    emit_log("Processed-incident memory cleared — all incidents eligible again.", "WARN")
    return jsonify({"cleared": True})


# ═══════════════════════════════════════════════════════════════════════════
#  STARTUP
# ═══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("\n🚀 RITM Approver Change — Webhook-First Engine")
    print("   Trigger : POST /webhook/incident  (ServiceNow Business Rule)")
    print("   Fallback: Background poller (safety net for missed webhooks)")
    print(f"   Open    : http://localhost:5000\n")

    # Worker thread — processes incidents from the work queue
    threading.Thread(target=_worker_loop, daemon=True, name="worker").start()

    # Fallback poller — safety net
    threading.Thread(target=_poller_loop, daemon=True, name="poller").start()

    app.run(debug=False, host="0.0.0.0", port=5000, threaded=True)
