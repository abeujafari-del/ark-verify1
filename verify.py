import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from urllib.parse import urlencode

import discord
import httpx
import uvicorn
from discord.ext import commands
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import RedirectResponse

BOT_TOKEN = os.environ["BOT_TOKEN"]
API_KEY = os.environ["API_KEY"]
CLIENT_ID = os.environ["CLIENT_ID"]
CLIENT_SECRET = os.environ["CLIENT_SECRET"]
GUILD_ID = os.environ["GUILD_ID"]
SIGN_KEY = os.environ["SIGN_KEY"].encode()
APP_SCHEME = os.environ["APP_SCHEME"] # from AndroidManifest.xml
BASE_URL = os.environ.get("BASE_URL", "https://ark-verify1-6.onrender.com").rstrip("/")
REDIRECT_URI = BASE_URL + "/auth/discord/callback"

SESSION_SECONDS = 30 * 24 * 3600
VERIFIED_FILE = "verified.json"
ADMIN_IDS = set(os.environ.get("ADMIN_IDS", "").split(","))

states = {} # state -> expiry
tickets = {} # ticket -> (user, expiry)


# ---------- signed session tokens (survive restarts) ----------
def make_token(user):
    data = dict(user, exp=int(time.time()) + SESSION_SECONDS)
    body = base64.urlsafe_b64encode(json.dumps(data).encode()).decode()
    sig = hmac.new(SIGN_KEY, body.encode(), hashlib.sha256).hexdigest()
    return body + "." + sig


def read_token(authorization):
    try:
        token = authorization.split()[-1]
        body, sig = token.rsplit(".", 1)
        good = hmac.new(SIGN_KEY, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            raise ValueError
        data = json.loads(base64.urlsafe_b64decode(body))
        if data.pop("exp") < time.time():
            raise ValueError
        return data
    except Exception:
        raise HTTPException(status_code=401, detail="unauthorized")


# ---------- bot ----------
def load_verified():
    try:
        with open(VERIFIED_FILE) as f:
            return set(json.load(f))
    except FileNotFoundError:
        return set()


verified = load_verified()

intents = discord.Intents.default()
intents.message_content = True
bot = commands.Bot(command_prefix="!", intents=intents)


class VerifyView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=None)

    @discord.ui.button(label="Verify", style=discord.ButtonStyle.success, custom_id="verify_btn")
    async def verify(self, interaction: discord.Interaction, button: discord.ui.Button):
        name = interaction.user.name.lower()
        verified.add(name)
        with open(VERIFIED_FILE, "w") as f:
            json.dump(list(verified), f)
        await interaction.response.send_message(
            f"You are verified as **{name}**. You can enter the game now.", ephemeral=True)


@bot.event
async def on_ready():
    bot.add_view(VerifyView())
    print("Bot ready as", bot.user)


@bot.command()
@commands.has_permissions(administrator=True)
async def setupverify(ctx):
    await ctx.send("Click the button to verify.", view=VerifyView())


# ---------- web ----------
app = FastAPI()


def back_to_game(**params):
    return RedirectResponse(f"{APP_SCHEME}://login?{urlencode(params)}", status_code=302)


@app.get("/check/{name}")
async def check(name: str, x_api_key: str = Header(None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=403, detail="forbidden")
    return {"verified": name.lower() in verified}


@app.get("/auth/discord/start")
async def discord_start():
    state = secrets.token_urlsafe(24)
    states[state] = time.time() + 600
    query = urlencode({
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": "identify guilds.members.read",
        "state": state,
    })
    return RedirectResponse("https://discord.com/oauth2/authorize?" + query)


@app.get("/auth/discord/callback")
async def discord_callback(code: str = None, state: str = None):
    if not code or states.pop(state, 0) < time.time():
        return back_to_game(error="login_failed")
    async with httpx.AsyncClient(timeout=20) as http:
        res = await http.post(
            "https://discord.com/api/oauth2/token",
            data={"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI},
            auth=(CLIENT_ID, CLIENT_SECRET),
        )
        if res.status_code != 200:
            return back_to_game(error="login_failed")
        headers = {"Authorization": "Bearer " + res.json()["access_token"]}
        member = await http.get(
            f"https://discord.com/api/users/@me/guilds/{GUILD_ID}/member", headers=headers)
    if member.status_code != 200:
        return back_to_game(error="not_member")
    info = member.json()["user"]
    user = {
        "id": info["id"],
        "name": info.get("global_name") or info["username"],
        "avatar": info.get("avatar") or "",
        "isAdmin": info["id"] in ADMIN_IDS,
        "godConsole": False,
    }
    ticket = secrets.token_urlsafe(32)
    tickets[ticket] = (user, time.time() + 120)
    return back_to_game(ticket=ticket)


@app.post("/api/login/ticket")
async def login_ticket(request: Request):
    body = await request.json()
    user, expiry = tickets.pop(body.get("ticket"), (None, 0))
    if not user or expiry < time.time():
        raise HTTPException(status_code=401, detail="bad_ticket")
    return {"token": make_token(user), "user": user}


@app.get("/api/me")
async def me(authorization: str = Header(None)):
    return read_token(authorization)


@app.post("/api/logout")
async def logout():
    return {"ok": True}


async def main():
    port = int(os.environ.get("PORT", 8000))
    server = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=port, log_level="info"))
    await asyncio.gather(server.serve(), bot.start(BOT_TOKEN))


asyncio.run(main()) 
