# Firemain.py — NEXA Scanner (RAM/CPU optimized)

import os
import asyncio
import aiohttp
import logging
import time
import json
import re
import gc
from datetime import date
from aiohttp import web
from aiogram import Bot, Dispatcher, F, Router
from aiogram.types import (
    Message, CallbackQuery, InlineKeyboardMarkup, InlineKeyboardButton,
    BufferedInputFile
)
from aiogram.filters import CommandStart

try:
    import psutil
    PSUTIL_OK = True
except ImportError:
    PSUTIL_OK = False

# ================= CONFIG =================
MAIN_BOT_TOKEN = "9255401175:AAFcOSdtbBPGwZ0-xnIi411pV2csBn8M26I"
AUDIT_GROUP_ID = "-1004304107648"
OWNER_ID = "8341244619"
PORT = 8080

# RAM/CPU tuned
CONCURRENCY = 25        # 100 -> 25
CHUNK_SIZE = 50         # ek baar mein 50 URLs memory mein

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
log = logging.getLogger("NexaScanner")

main_bot = Bot(token=MAIN_BOT_TOKEN)
dp = Dispatcher()
router = Router()
dp.include_router(router)

# ================= GLOBALS =================
BOT_ENABLED = True
KILL_EVENT = asyncio.Event()
SCAN_QUEUE = asyncio.PriorityQueue()
PENDING_USERS = set()
CURRENT_JOB = None
SETTINGS_FILE = "settings.json"
_CPU_PRIMED = False

# ================= SETTINGS =================
def get_settings():
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return {"bot_enabled": True, "start_date": str(date.today()), "daily_scans": {}, "users": {}}

def save_settings(d):
    with open(SETTINGS_FILE, "w") as f:
        json.dump(d, f)

def refresh_bot_state():
    global BOT_ENABLED
    s = get_settings()
    today = str(date.today())
    if s.get("start_date") != today:
        s["start_date"] = today
        s["daily_scans"] = {}
        save_settings(s)
    BOT_ENABLED = bool(s.get("bot_enabled", True))
    return s

def set_bot_enabled(val):
    global BOT_ENABLED
    s = get_settings()
    s["bot_enabled"] = bool(val)
    save_settings(s)
    BOT_ENABLED = bool(val)

def record_user_scan(user):
    s = get_settings()
    today = str(date.today())
    if s.get("start_date") != today:
        s["start_date"] = today
        s["daily_scans"] = {}
    scans = s.get("daily_scans", {})
    uid = str(user.id)
    scans[uid] = scans.get(uid, 0) + 1
    s["daily_scans"] = scans
    users = s.get("users", {})
    users[uid] = {"name": user.full_name or "User", "username": user.username or "", "id": user.id}
    s["users"] = users
    save_settings(s)

# ================= URL EXTRACT =================
URL_PATTERN = re.compile(
    r'(https?://[a-zA-Z0-9-]+\.firebaseio\.com|https?://[a-zA-Z0-9-]+\.firebasedatabase\.app)'
)

def extract_valid_url(text):
    if not text:
        return None
    m = URL_PATTERN.search(text)
    if not m:
        return None
    return m.group(0).replace("http://", "https://").rstrip("/")

# ================= SCAN ENGINE =================
async def scan_single_firebase(session, raw_text, sem):
    base_url = extract_valid_url(raw_text)
    if not base_url:
        return {"input": raw_text.strip(), "url": "Invalid / No URL Found",
                "firebase": False, "valid": False, "status": "INVALID_URL",
                "code": "-", "total": 0, "online": 0, "offline": 0}
    display_url = base_url.replace("https://", "")
    total_dev, online_dev, offline_dev = 0, 0, 0
    status, code = "UNKNOWN", ""

    async with sem:
        try:
            async with session.get(f"{base_url}/.json", timeout=8, ssl=False) as resp:
                code = resp.status
                if resp.status == 200:
                    status = "ACTIVE"
                elif resp.status in [401, 403]:
                    return {"input": raw_text.strip(), "url": display_url, "firebase": True,
                            "valid": False, "status": "INACCESSIBLE", "code": code,
                            "total": 0, "online": 0, "offline": 0}
                else:
                    return {"input": raw_text.strip(), "url": display_url, "firebase": True,
                            "valid": False, "status": "ERROR", "code": code,
                            "total": 0, "online": 0, "offline": 0}

            async with session.get(f"{base_url}/clients.json", timeout=10, ssl=False) as resp:
                if resp.status == 200:
                    try:
                        data = await resp.json()
                    except Exception:
                        data = None
                    if isinstance(data, dict):
                        total_dev = len(data.keys())
                        for dev_id, dev_data in data.items():
                            if isinstance(dev_data, dict):
                                is_online = any([
                                    dev_data.get("isOnline") is True,
                                    dev_data.get("online") is True,
                                    dev_data.get("connected") is True,
                                    dev_data.get("status") in ["online", "active", True, 1]
                                ])
                                if is_online:
                                    online_dev += 1
                                else:
                                    offline_dev += 1
                    else:
                        status = "NO_CLIENTS"
                else:
                    status = "NO_CLIENTS"

            return {"input": raw_text.strip(), "url": display_url, "firebase": True,
                    "valid": online_dev >= 1, "status": status, "code": 200,
                    "total": total_dev, "online": online_dev, "offline": offline_dev}

        except asyncio.TimeoutError:
            return {"input": raw_text.strip(), "url": display_url, "firebase": True,
                    "valid": False, "status": "TIMEOUT", "code": "ERR",
                    "total": 0, "online": 0, "offline": 0}
        except Exception as e:
            return {"input": raw_text.strip(), "url": display_url, "firebase": True,
                    "valid": False, "status": "CONN_ERR", "code": str(e)[:15],
                    "total": 0, "online": 0, "offline": 0}

class Progress:
    __slots__ = ("total", "done", "online", "offline", "valid", "invalid")
    def __init__(self, total):
        self.total = total
        self.done = 0
        self.online = 0
        self.offline = 0
        self.valid = 0
        self.invalid = 0

async def scan_urls(urls, progress, kill_evt):
    sem = asyncio.Semaphore(CONCURRENCY)
    results = []
    conn = aiohttp.TCPConnector(
        limit=CONCURRENCY,
        limit_per_host=5,
        ttl_dns_cache=300,
        force_close=True,
        enable_cleanup_closed=True
    )
    timeout = aiohttp.ClientTimeout(total=20, connect=6, sock_read=8)

    async with aiohttp.ClientSession(connector=conn, timeout=timeout) as session:
        for start in range(0, len(urls), CHUNK_SIZE):
            if kill_evt.is_set():
                break
            chunk = urls[start:start + CHUNK_SIZE]

            async def worker(raw):
                if kill_evt.is_set():
                    return None
                try:
                    return await scan_single_firebase(session, raw, sem)
                except Exception:
                    return None

            tasks = [asyncio.create_task(worker(u)) for u in chunk]
            for fut in asyncio.as_completed(tasks):
                try:
                    res = await fut
                except Exception:
                    res = None
                if res is None:
                    continue

                # drop raw input for valid firebases to save RAM
                if res.get("firebase") and res["url"] != "Invalid / No URL Found":
                    res.pop("input", None)

                results.append(res)
                progress.done += 1
                if res["valid"]:
                    progress.valid += 1
                else:
                    progress.invalid += 1
                if res["firebase"]:
                    progress.online += res["online"]
                    progress.offline += res["offline"]

            del tasks
            gc.collect()

    return results

# ================= PROGRESS UPDATER =================
async def progress_updater(msg, progress, stop_evt, kill_evt):
    while not stop_evt.is_set():
        if kill_evt.is_set():
            try:
                await msg.edit_text("🛑 Scan killed by owner.")
            except Exception:
                pass
            return
        try:
            text = (
                f"⏳ Scanning... [{progress.done}/{progress.total}]\n"
                f"━━━━━━━━━━━━━━━━━━━━━━\n"
                f"🟢 Online: {progress.online} | 🔴 Offline: {progress.offline}\n\n"
                f"✅ Valid: {progress.valid} | ❌ Invalid: {progress.invalid}"
            )
            await msg.edit_text(text)
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop_evt.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            continue

# ================= FILE BUILDERS =================
def build_valid_txt(results):
    valid = [r for r in results if r["valid"] and r["online"] > 0]
    valid.sort(key=lambda r: r["online"], reverse=True)
    lines = []
    for r in valid:
        u = r["url"] if r["url"].startswith("http") else f"https://{r['url']}"
        lines.append(u)
    return "\n".join(lines) if lines else ""

def build_invalid_txt(results):
    inv = [r for r in results if not r["valid"]]
    lines = []
    for r in inv:
        if r["firebase"]:
            u = r["url"] if r["url"].startswith("http") else f"https://{r['url']}"
            lines.append(u)
        else:
            lines.append(r.get("input") or r.get("url") or "")
    return "\n".join(lines) if lines else ""

def build_report(results, duration):
    total = len(results)
    valid_count = sum(1 for r in results if r["valid"] and r["online"] > 0)
    invalid_count = total - valid_count
    total_online = sum(r["online"] for r in results if r["firebase"])
    total_offline = sum(r["offline"] for r in results if r["firebase"])
    return (
        f"📊 FIREBASE SCAN REPORT\n"
        f"━━━━━━━━━━━━━━━━━━━━━━\n"
        f"🟢 TOTAL ONLINE: {total_online}\n"
        f"🔴 Total Offline: {total_offline}\n\n\n"
        f"🌐 Total Panels: {total}\n"
        f"  • ✅ Valid: {valid_count}\n"
        f"  • ❌ Invalid: {invalid_count}\n"
        f"⏱ Time: {duration}s"
    )

# ================= AUDIT FORWARD =================
async def audit_forward(user, kind, extra, original_msg):
    if not AUDIT_GROUP_ID:
        return
    try:
        name = user.full_name or "Unknown"
        uid = user.id
        uname = f"@{user.username}" if user.username else "—"
        header = (
            f"👤 [{name}](tg://user?id={uid})\n"
            f"🔗 {uname}\n"
            f"🆔 `{uid}`\n"
            f"📩 {kind}: {extra}"
        )
        await main_bot.send_message(
            AUDIT_GROUP_ID, header,
            parse_mode="Markdown",
            disable_web_page_preview=True
        )
        try:
            await main_bot.forward_message(
                chat_id=AUDIT_GROUP_ID,
                from_chat_id=original_msg.chat.id,
                message_id=original_msg.message_id
            )
        except Exception as e:
            log.warning(f"audit forward: {e}")
    except Exception as e:
        log.warning(f"audit: {e}")

# ================= SYSTEM STATS =================
def get_system_stats():
    if not PSUTIL_OK:
        return "N/A", "N/A"
    try:
        global _CPU_PRIMED
        if not _CPU_PRIMED:
            psutil.cpu_percent(interval=None)
            _CPU_PRIMED = True
        cpu = psutil.cpu_percent(interval=None)
        mem = psutil.virtual_memory()
        return f"{cpu:.1f}%", f"{mem.percent:.1f}% ({mem.used // (1024*1024)}MB / {mem.total // (1024*1024)}MB)"
    except Exception:
        return "N/A", "N/A"

# ================= OWNER KEYBOARDS =================
def owner_panel_kb():
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="👥 Users", callback_data="own_users:0")],
        [InlineKeyboardButton(text="📊 Dashboard", callback_data="own_dash")],
        [InlineKeyboardButton(
            text="🟢 Bot ON" if BOT_ENABLED else "🔴 Bot OFF",
            callback_data="own_toggle"
        )],
        [InlineKeyboardButton(text="🛑 KILL ALL", callback_data="own_kill")],
    ])

def users_kb(users_items, page=0, per_page=10):
    total = len(users_items)
    start = page * per_page
    end = start + per_page
    page_items = users_items[start:end]
    kb = []
    for uid, info in page_items:
        name = info.get("name", "User")
        kb.append([InlineKeyboardButton(
            text=f"👤 {name}",
            url=f"tg://user?id={uid}"
        )])
    nav = []
    if page > 0:
        nav.append(InlineKeyboardButton(text="⬅ Prev", callback_data=f"own_users:{page-1}"))
    if end < total:
        nav.append(InlineKeyboardButton(text="Next ➡", callback_data=f"own_users:{page+1}"))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton(text="🏠 Panel", callback_data="own_panel")])
    return InlineKeyboardMarkup(inline_keyboard=kb)

def kill_kb():
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🛑 KILL NOW", callback_data="own_kill_confirm")],
        [InlineKeyboardButton(text="🏠 Panel", callback_data="own_panel")]
    ])

# ================= OWNER HANDLERS =================
@router.message(CommandStart())
async def start_cmd(message: Message):
    if message.from_user.id != OWNER_ID:
        await message.answer("Send firebase URLs or a .txt file to scan.")
        return
    refresh_bot_state()
    await message.answer(
        "🛠 **OWNER PANEL**\nChoose an option:",
        reply_markup=owner_panel_kb(),
        parse_mode="Markdown"
    )

@router.callback_query(F.data == "own_panel")
async def cb_owner_panel(cq: CallbackQuery):
    if cq.from_user.id != OWNER_ID:
        return await cq.answer("Not authorized", show_alert=True)
    refresh_bot_state()
    await cq.message.edit_text(
        "🛠 **OWNER PANEL**\nChoose an option:",
        reply_markup=owner_panel_kb(),
        parse_mode="Markdown"
    )

@router.callback_query(F.data.startswith("own_users:"))
async def cb_owner_users(cq: CallbackQuery):
    if cq.from_user.id != OWNER_ID:
        return await cq.answer("Not authorized", show_alert=True)
    page = int(cq.data.split(":")[1])
    s = refresh_bot_state()
    users = s.get("users", {})
    if not users:
        return await cq.answer("No users yet.", show_alert=True)
    items = list(users.items())
    await cq.message.edit_text(
        f"👥 **USERS** — total: {len(items)}\nTap a name to open profile:",
        reply_markup=users_kb(items, page),
        parse_mode="Markdown"
    )

@router.callback_query(F.data == "own_dash")
async def cb_owner_dashboard(cq: CallbackQuery):
    if cq.from_user.id != OWNER_ID:
        return await cq.answer("Not authorized", show_alert=True)
    s = refresh_bot_state()
    scans = s.get("daily_scans", {})
    users = s.get("users", {})
    total_scans = sum(scans.values())
    cpu, mem = get_system_stats()

    cur = "idle"
    if CURRENT_JOB:
        cur = f"{CURRENT_JOB['user_name']} ({CURRENT_JOB['user_id']}) — {CURRENT_JOB['kind']}"

    lines = [
        "📊 **DASHBOARD**",
        "━━━━━━━━━━━━━━━━━━━━━━",
        f"📅 Date: {s.get('start_date', '—')}",
        f"🔢 Total scans today: **{total_scans}**",
        f"👥 Total users: **{len(users)}**",
        f"🟢 Bot: {'ON' if BOT_ENABLED else 'OFF'}",
        f"⚙️ CPU: {cpu}",
        f"💾 RAM: {mem}",
        f"🔥 Scanning: {cur}",
        f"📦 Queue: {SCAN_QUEUE.qsize()}",
    ]
    if scans:
        lines.append("━━━━━━━━━━━━━━━━━━━━━━")
        lines.append("**Per-user scans today:**")
        top = sorted(scans.items(), key=lambda x: x[1], reverse=True)[:30]
        for uid, cnt in top:
            nm = users.get(uid, {}).get("name", uid)
            lines.append(f"• {nm} — {cnt}")

    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🔄 Refresh", callback_data="own_dash")],
        [InlineKeyboardButton(text="🛑 KILL ALL", callback_data="own_kill")],
        [InlineKeyboardButton(text="🏠 Panel", callback_data="own_panel")]
    ])
    await cq.message.edit_text("\n".join(lines), reply_markup=kb, parse_mode="Markdown")

@router.callback_query(F.data == "own_toggle")
async def cb_owner_toggle(cq: CallbackQuery):
    if cq.from_user.id != OWNER_ID:
        return await cq.answer("Not authorized", show_alert=True)
    refresh_bot_state()
    set_bot_enabled(not BOT_ENABLED)
    await cq.answer(f"Bot is now {'ON' if BOT_ENABLED else 'OFF'}")
    await cq.message.edit_text(
        "🛠 **OWNER PANEL**\nChoose an option:",
        reply_markup=owner_panel_kb(),
        parse_mode="Markdown"
    )

@router.callback_query(F.data == "own_kill")
async def cb_owner_kill(cq: CallbackQuery):
    if cq.from_user.id != OWNER_ID:
        return await cq.answer("Not authorized", show_alert=True)
    await cq.message.edit_text(
        "🛑 **KILL ALL SCANS?**\nCurrent scan will abort and queue will be cleared.",
        reply_markup=kill_kb(),
        parse_mode="Markdown"
    )

@router.callback_query(F.data == "own_kill_confirm")
async def cb_owner_kill_confirm(cq: CallbackQuery):
    if cq.from_user.id != OWNER_ID:
        return await cq.answer("Not authorized", show_alert=True)
    KILL_EVENT.set()
    cleared = 0
    while not SCAN_QUEUE.empty():
        try:
            SCAN_QUEUE.get_nowait()
            SCAN_QUEUE.task_done()
            cleared += 1
        except Exception:
            break
    PENDING_USERS.clear()
    await cq.answer(f"Killed. Cleared {cleared} queued.", show_alert=True)
    await asyncio.sleep(1.0)
    KILL_EVENT.clear()
    await cq.message.edit_text(
        "🛠 **OWNER PANEL**\nChoose an option:",
        reply_markup=owner_panel_kb(),
        parse_mode="Markdown"
    )

# ================= USER INPUT =================
def enqueue_job(user, chat_id, kind, payload, original_msg):
    priority = 0 if user.id == OWNER_ID else 1
    job = {
        "user_id": user.id,
        "user_name": user.full_name or "User",
        "username": user.username or "",
        "chat_id": chat_id,
        "kind": kind,
        "payload": payload,
        "original_msg": original_msg,
    }
    SCAN_QUEUE.put_nowait((priority, time.time(), job))
    PENDING_USERS.add(user.id)

@router.message(F.document)
async def handle_document(message: Message):
    user = message.from_user
    if user.id != OWNER_ID and not BOT_ENABLED:
        return
    if not message.document.file_name.endswith(".txt"):
        return
    if user.id in PENDING_USERS:
        return await message.answer("⏳ You already have a scan in queue.")

    try:
        file_path = f"temp_{message.document.file_id}.txt"
        await main_bot.download(message.document, destination=file_path)
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
        os.remove(file_path)
    except Exception as e:
        log.error(f"file read error: {e}")
        return

    if not lines:
        return await message.answer("❌ File is empty.")
    if not any(extract_valid_url(ln) for ln in lines):
        return await message.answer("❌ No valid firebase URLs found.")

    record_user_scan(user)
    asyncio.create_task(audit_forward(user, "TXT", message.document.file_name, message))
    await message.answer("🚀 Aapka scan start ho gaya hai!")
    enqueue_job(user, message.chat.id, "TXT", lines, message)

@router.message(F.text)
async def handle_text(message: Message):
    user = message.from_user
    text = message.text or ""
    if text.startswith("/"):
        return
    if user.id != OWNER_ID and not BOT_ENABLED:
        return

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    valid_lines = [ln for ln in lines if extract_valid_url(ln)]
    if not valid_lines:
        return
    if user.id in PENDING_USERS:
        return await message.answer("⏳ You already have a scan in queue.")

    record_user_scan(user)
    asyncio.create_task(audit_forward(user, "URL", valid_lines[0], message))
    await message.answer("🚀 Aapka scan start ho gaya hai!")
    enqueue_job(user, message.chat.id, "URL", lines, message)

# ================= QUEUE WORKER =================
async def queue_worker():
    global CURRENT_JOB
    while True:
        try:
            priority, ts, job = await SCAN_QUEUE.get()
        except asyncio.CancelledError:
            break

        if KILL_EVENT.is_set():
            SCAN_QUEUE.task_done()
            PENDING_USERS.discard(job["user_id"])
            continue

        CURRENT_JOB = job
        try:
            await process_job(job)
        except Exception as e:
            log.error(f"job err: {e}")
        finally:
            CURRENT_JOB = None
            SCAN_QUEUE.task_done()
            PENDING_USERS.discard(job["user_id"])
            gc.collect()

async def process_job(job):
    urls = job["payload"]
    total = len(urls)
    if total == 0:
        return

    progress = Progress(total)
    stop_evt = asyncio.Event()

    prog_msg = await main_bot.send_message(
        job["chat_id"],
        f"⏳ Scanning... [0/{total}]\n"
        f"━━━━━━━━━━━━━━━━━━━━━━\n"
        f"🟢 Online: 0 | 🔴 Offline: 0\n\n"
        f"✅ Valid: 0 | ❌ Invalid: 0"
    )

    updater = asyncio.create_task(progress_updater(prog_msg, progress, stop_evt, KILL_EVENT))

    t0 = time.time()
    try:
        results = await scan_urls(urls, progress, KILL_EVENT)
    except Exception as e:
        stop_evt.set()
        await updater
        try:
            await prog_msg.edit_text(f"❌ Scan error: {e}")
        except Exception:
            pass
        return
    duration = round(time.time() - t0, 2)

    stop_evt.set()
    await updater

    if KILL_EVENT.is_set():
        try:
            await prog_msg.edit_text("🛑 Scan killed by owner.")
        except Exception:
            pass
        return

    try:
        await prog_msg.edit_text(
            f"✅ Scan complete [{progress.done}/{total}]\n"
            f"━━━━━━━━━━━━━━━━━━━━━━\n"
            f"🟢 Online: {progress.online} | 🔴 Offline: {progress.offline}\n\n"
            f"✅ Valid: {progress.valid} | ❌ Invalid: {progress.invalid}"
        )
    except Exception:
        pass

    report = build_report(results, duration)
    try:
        await main_bot.send_message(job["chat_id"], report)
    except Exception as e:
        log.error(f"report send err: {e}")

    valid_txt = build_valid_txt(results)
    invalid_txt = build_invalid_txt(results)

    valid_content = valid_txt if valid_txt.strip() else "NO VALID ONLINE FIREBASE FOUND\n"
    try:
        await main_bot.send_document(
            job["chat_id"],
            BufferedInputFile(valid_content.encode("utf-8"), filename="valid_online.txt"),
            caption="✅ Valid — online only, highest online first"
        )
    except Exception as e:
        log.error(f"valid file err: {e}")

    invalid_content = invalid_txt if invalid_txt.strip() else "NO INVALID FIREBASE FOUND\n"
    try:
        await main_bot.send_document(
            job["chat_id"],
            BufferedInputFile(invalid_content.encode("utf-8"), filename="invalid.txt"),
            caption="❌ Invalid — 0 online + non-firebase"
        )
    except Exception as e:
        log.error(f"invalid file err: {e}")

    # free big list after sending
    results.clear()
    gc.collect()

# ================= WEB SERVER =================
async def web_server():
    async def health(request):
        return web.Response(text="Nexa Scanner running")
    app = web.Application()
    app.router.add_get("/", health)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", PORT)
    await site.start()

async def main():
    global _CPU_PRIMED
    if PSUTIL_OK:
        try:
            psutil.cpu_percent(interval=None)
            _CPU_PRIMED = True
        except Exception:
            pass
    refresh_bot_state()
    asyncio.create_task(web_server())
    asyncio.create_task(queue_worker())
    log.info("Nexa Scanner started.")
    await dp.start_polling(main_bot)

if __name__ == "__main__":
    asyncio.run(main())
