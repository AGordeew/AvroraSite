#!/usr/bin/env python3
"""AvroraLife server — stdlib only, no dependencies."""
import base64
import hashlib
import json
import os
import re
import secrets
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, unquote

BASE_DIR = Path(__file__).resolve().parent
DATA_FILE = BASE_DIR / "data" / "db.json"
UPLOAD_DIR = BASE_DIR / "uploads"
INDEX_FILE = BASE_DIR / "index.html"
PORT = int(os.environ.get("PORT", "8000"))
MAX_BODY = 60 * 1024 * 1024  # 60 MB

lock = threading.Lock()
db = None


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def new_id():
    return uuid.uuid4().hex


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return salt, digest


def public_user(u):
    return {
        "id": u["id"],
        "login": u["login"],
        "firstName": u.get("firstName", ""),
        "lastName": u.get("lastName", ""),
        "role": u["role"],
        "createdAt": u.get("createdAt", ""),
    }


def default_db():
    return {"users": [], "sessions": [], "news": [], "podcasts": [], "photos": [], "polls": [], "responses": []}


def load_db():
    global db
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    if DATA_FILE.exists():
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                db = json.load(f)
            for key, val in default_db().items():
                db.setdefault(key, val)
        except Exception:
            db = default_db()
    else:
        db = default_db()
    seed()
    save_db()


def save_db():
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = DATA_FILE.with_suffix(".tmp.json")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False, indent=2)
    tmp.replace(DATA_FILE)


def seed():
    # Founder account
    founder = next((u for u in db["users"] if u["login"].lower() == "avrora"), None)
    if not founder:
        salt, digest = hash_password("Avrora Life")
        founder = {
            "id": new_id(),
            "login": "Avrora",
            "passwordSalt": salt,
            "passwordHash": digest,
            "firstName": "Avrora",
            "lastName": "Life",
            "role": "founder",
            "createdAt": now_iso(),
        }
        db["users"].append(founder)
    else:
        founder["role"] = "founder"

    # Welcome news (once)
    if not db["news"]:
        db["news"].append({
            "id": new_id(),
            "authorId": founder["id"],
            "authorName": "Avrora",
            "title": "Добро пожаловать в AvroraLife",
            "text": "Это наше общее пространство: здесь будут новости, подкасты, фотографии из альбома и опросы. Заходите, слушайте, смотрите и делитесь своим мнением — мы всегда рады вам.",
            "createdAt": now_iso(),
        })


def user_from_token(handler):
    auth = handler.headers.get("Authorization", "")
    token = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token:
        return None
    sess = next((s for s in db["sessions"] if s["token"] == token), None)
    if not sess:
        return None
    return next((u for u in db["users"] if u["id"] == sess["userId"]), None)


def ext_from_mime(mime, fallback="bin"):
    mime = (mime or "").lower()
    mapping = {
        "audio/webm": "webm",
        "audio/ogg": "ogg",
        "audio/mpeg": "mp3",
        "audio/mp3": "mp3",
        "audio/wav": "wav",
        "audio/x-wav": "wav",
        "audio/mp4": "m4a",
        "audio/x-m4a": "m4a",
        "audio/aac": "aac",
        "image/jpeg": "jpg",
        "image/png": "png",
        "image/webp": "webp",
        "image/gif": "gif",
    }
    for key, ext in mapping.items():
        if mime.startswith(key):
            return ext
    return fallback


def decode_base64(data_str):
    if not data_str:
        raise ValueError("empty data")
    if "," in data_str and data_str.startswith("data:"):
        data_str = data_str.split(",", 1)[1]
    return base64.b64decode(data_str, validate=False)


class Handler(BaseHTTPRequestHandler):
    server_version = "AvroraLife/1.0"

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    def send_json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("too_large")
        raw = self.rfile.read(length) if length else b"{}"
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        path = urlparse(self.path).path
        with lock:
            if path == "/api/me":
                user = user_from_token(self)
                if not user:
                    return self.send_json({"error": "Не авторизован"}, 401)
                return self.send_json({"user": public_user(user)})
            if path == "/api/data":
                user = user_from_token(self)
                if not user:
                    return self.send_json({"error": "Не авторизован"}, 401)
                is_founder = user["role"] == "founder"
                if is_founder:
                    responses = sorted(db["responses"], key=lambda r: r.get("createdAt", ""), reverse=True)
                else:
                    responses = [r for r in db["responses"] if r["userId"] == user["id"]]
                return self.send_json({
                    "user": public_user(user),
                    "news": sorted(db["news"], key=lambda x: x.get("createdAt", ""), reverse=True),
                    "podcasts": sorted(db["podcasts"], key=lambda x: x.get("createdAt", ""), reverse=True),
                    "photos": sorted(db["photos"], key=lambda x: x.get("createdAt", ""), reverse=True),
                    "polls": sorted(db["polls"], key=lambda x: x.get("createdAt", ""), reverse=True),
                    "responses": responses,
                })
            if path.startswith("/uploads/"):
                return self.serve_upload(unquote(path[len("/uploads/"):]))
            if path == "/" or path == "/index.html":
                return self.serve_index()
        return self.send_json({"error": "Not found"}, 404)

    def serve_index(self):
        if not INDEX_FILE.exists():
            return self.send_json({"error": "index.html not found"}, 404)
        data = INDEX_FILE.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def serve_upload(self, filename):
        # prevent directory traversal
        safe = Path(filename).name
        fp = UPLOAD_DIR / safe
        if not fp.exists() or not fp.is_file():
            return self.send_json({"error": "Файл не найден"}, 404)
        data = fp.read_bytes()
        suffix = fp.suffix.lower()
        types = {
            ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
            ".webp": "image/webp", ".gif": "image/gif",
            ".mp3": "audio/mpeg", ".webm": "audio/webm", ".ogg": "audio/ogg",
            ".wav": "audio/wav", ".m4a": "audio/mp4", ".aac": "audio/aac",
        }
        self.send_response(200)
        self.send_header("Content-Type", types.get(suffix, "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            with lock:
                return self.handle_post(path)
        except ValueError as e:
            msg = str(e)
            if msg == "too_large":
                return self.send_json({"error": "Файл слишком большой (максимум 60 МБ)"}, 413)
            return self.send_json({"error": "Неверные данные запроса"}, 400)
        except Exception as e:
            print("POST error:", repr(e), flush=True)
            try:
                return self.send_json({"error": "Ошибка сервера: " + str(e)}, 500)
            except Exception:
                return None

    def handle_post(self, path):
        # --- Auth ---
        if path == "/api/register":
            body = self.read_json()
            login = (body.get("login") or "").strip()
            password = body.get("password") or ""
            first = (body.get("firstName") or "").strip()
            last = (body.get("lastName") or "").strip()
            if len(login) < 3:
                return self.send_json({"error": "Логин должен быть не короче 3 символов"}, 400)
            if len(password) < 4:
                return self.send_json({"error": "Пароль должен быть не короче 4 символов"}, 400)
            if not first or not last:
                return self.send_json({"error": "Укажите имя и фамилию"}, 400)
            if any(u["login"].lower() == login.lower() for u in db["users"]):
                return self.send_json({"error": "Такой логин уже занят"}, 409)
            salt, digest = hash_password(password)
            user = {
                "id": new_id(), "login": login, "passwordSalt": salt, "passwordHash": digest,
                "firstName": first, "lastName": last, "role": "user", "createdAt": now_iso(),
            }
            db["users"].append(user)
            token = secrets.token_hex(32)
            db["sessions"].append({"token": token, "userId": user["id"]})
            save_db()
            return self.send_json({"token": token, "user": public_user(user)}, 201)

        if path == "/api/login":
            body = self.read_json()
            login = (body.get("login") or "").strip()
            password = body.get("password") or ""
            user = next((u for u in db["users"] if u["login"].lower() == login.lower()), None)
            if not user:
                return self.send_json({"error": "Неверный логин или пароль"}, 401)
            _, digest = hash_password(password, user["passwordSalt"])
            if digest != user["passwordHash"]:
                return self.send_json({"error": "Неверный логин или пароль"}, 401)
            token = secrets.token_hex(32)
            db["sessions"].append({"token": token, "userId": user["id"]})
            save_db()
            return self.send_json({"token": token, "user": public_user(user)})

        if path == "/api/logout":
            auth = self.headers.get("Authorization", "")
            token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            db["sessions"] = [s for s in db["sessions"] if s["token"] != token]
            save_db()
            return self.send_json({"ok": True})

        # --- Everything below requires auth ---
        user = user_from_token(self)
        if not user:
            return self.send_json({"error": "Сначала войдите в аккаунт"}, 401)
        is_founder = user["role"] == "founder"
        author_name = f"{user.get('firstName','')} {user.get('lastName','')}".strip() or user["login"]

        if path == "/api/news":
            if not is_founder:
                return self.send_json({"error": "Только основатель может публиковать новости"}, 403)
            body = self.read_json()
            title = (body.get("title") or "").strip()
            text = (body.get("text") or "").strip()
            if not title or not text:
                return self.send_json({"error": "Заполните заголовок и текст новости"}, 400)
            item = {"id": new_id(), "authorId": user["id"], "authorName": author_name,
                    "title": title, "text": text, "createdAt": now_iso()}
            db["news"].insert(0, item)
            save_db()
            return self.send_json({"item": item}, 201)

        if path == "/api/podcasts":
            if not is_founder:
                return self.send_json({"error": "Только основатель может загружать подкасты"}, 403)
            body = self.read_json()
            title = (body.get("title") or "").strip() or "Новый подкаст"
            mime = body.get("mime") or "audio/webm"
            ext = (body.get("ext") or "").strip().lower().lstrip(".") or ext_from_mime(mime)
            if ext not in ("mp3", "wav", "ogg", "webm", "m4a", "aac"):
                ext = ext_from_mime(mime)
            try:
                raw = decode_base64(body.get("data") or "")
            except Exception:
                return self.send_json({"error": "Не удалось прочитать аудиофайл"}, 400)
            if not raw:
                return self.send_json({"error": "Пустой аудиофайл"}, 400)
            filename = f"{new_id()}.{ext}"
            (UPLOAD_DIR / filename).write_bytes(raw)
            item = {"id": new_id(), "title": title, "filename": filename, "mime": mime,
                    "size": len(raw), "authorName": author_name, "createdAt": now_iso()}
            db["podcasts"].insert(0, item)
            save_db()
            return self.send_json({"item": item}, 201)

        if path == "/api/photos":
            if not is_founder:
                return self.send_json({"error": "Только основатель может загружать фото"}, 403)
            body = self.read_json()
            caption = (body.get("caption") or "").strip()
            mime = body.get("mime") or "image/jpeg"
            ext = (body.get("ext") or "").strip().lower().lstrip(".") or ext_from_mime(mime, "jpg")
            if ext not in ("jpg", "jpeg", "png", "webp", "gif"):
                ext = ext_from_mime(mime, "jpg")
            try:
                raw = decode_base64(body.get("data") or "")
            except Exception:
                return self.send_json({"error": "Не удалось прочитать фото"}, 400)
            if not raw:
                return self.send_json({"error": "Пустое фото"}, 400)
            filename = f"{new_id()}.{ext}"
            (UPLOAD_DIR / filename).write_bytes(raw)
            item = {"id": new_id(), "filename": filename, "caption": caption, "mime": mime,
                    "size": len(raw), "authorName": author_name, "createdAt": now_iso()}
            db["photos"].insert(0, item)
            save_db()
            return self.send_json({"item": item}, 201)

        if path == "/api/polls":
            if not is_founder:
                return self.send_json({"error": "Только основатель может создавать опросы"}, 403)
            body = self.read_json()
            title = (body.get("title") or "").strip()
            description = (body.get("description") or "").strip()
            questions_in = body.get("questions") or []
            if not title:
                return self.send_json({"error": "Укажите название опроса"}, 400)
            if not questions_in:
                return self.send_json({"error": "Добавьте хотя бы один вопрос"}, 400)
            questions = []
            for q in questions_in:
                qtext = (q.get("text") or "").strip()
                qtype = q.get("type") if q.get("type") in ("single", "multiple", "text", "rating") else "single"
                options = [str(o).strip() for o in (q.get("options") or []) if str(o).strip()]
                if not qtext:
                    return self.send_json({"error": "У одного из вопросов пуст текст — заполните все вопросы"}, 400)
                if qtype in ("single", "multiple") and len(options) < 2:
                    return self.send_json({"error": "Для вопроса «" + qtext[:40] + "» нужно минимум 2 варианта ответа"}, 400)
                questions.append({"id": new_id(), "text": qtext, "type": qtype,
                                  "options": options if qtype in ("single", "multiple") else []})
            poll = {"id": new_id(), "title": title, "description": description,
                    "questions": questions, "authorName": author_name, "createdAt": now_iso()}
            db["polls"].insert(0, poll)
            save_db()
            return self.send_json({"item": poll}, 201)

        m = re.match(r"^/api/polls/([^/]+)/respond$", path)
        if m:
            poll_id = m.group(1)
            poll = next((p for p in db["polls"] if p["id"] == poll_id), None)
            if not poll:
                return self.send_json({"error": "Опрос не найден"}, 404)
            if any(r["pollId"] == poll_id and r["userId"] == user["id"] for r in db["responses"]):
                return self.send_json({"error": "Вы уже проходили этот опрос"}, 409)
            body = self.read_json()
            answers = body.get("answers") or {}
            # validate answers present for every question
            for q in poll["questions"]:
                v = answers.get(q["id"])
                if v is None or v == "" or v == []:
                    return self.send_json({"error": "Ответьте на все вопросы: «" + q["text"][:60] + "»"}, 400)
            resp = {"id": new_id(), "pollId": poll_id, "userId": user["id"],
                    "userName": author_name, "login": user["login"],
                    "answers": answers, "createdAt": now_iso()}
            db["responses"].append(resp)
            save_db()
            return self.send_json({"item": resp}, 201)

        return self.send_json({"error": "Not found"}, 404)

    def do_DELETE(self):
        path = urlparse(self.path).path
        with lock:
            user = user_from_token(self)
            if not user:
                return self.send_json({"error": "Сначала войдите в аккаунт"}, 401)
            if user["role"] != "founder":
                return self.send_json({"error": "Только основатель может удалять материалы"}, 403)

            def delete_file(filename):
                try:
                    fp = UPLOAD_DIR / Path(filename).name
                    if fp.exists():
                        fp.unlink()
                except Exception:
                    pass

            m = re.match(r"^/api/news/([^/]+)$", path)
            if m:
                db["news"] = [x for x in db["news"] if x["id"] != m.group(1)]
                save_db()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/podcasts/([^/]+)$", path)
            if m:
                for x in list(db["podcasts"]):
                    if x["id"] == m.group(1):
                        delete_file(x.get("filename", ""))
                db["podcasts"] = [x for x in db["podcasts"] if x["id"] != m.group(1)]
                save_db()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/photos/([^/]+)$", path)
            if m:
                for x in list(db["photos"]):
                    if x["id"] == m.group(1):
                        delete_file(x.get("filename", ""))
                db["photos"] = [x for x in db["photos"] if x["id"] != m.group(1)]
                save_db()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/polls/([^/]+)$", path)
            if m:
                db["polls"] = [x for x in db["polls"] if x["id"] != m.group(1)]
                db["responses"] = [r for r in db["responses"] if r["pollId"] != m.group(1)]
                save_db()
                return self.send_json({"ok": True})

        return self.send_json({"error": "Not found"}, 404)


def main():
    load_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"AvroraLife running on 0.0.0.0:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
