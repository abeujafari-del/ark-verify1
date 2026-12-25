import os
import json
import asyncio
import discord
from discord.ext import commands
from fastapi import FastAPI, Header, HTTPException
import uvicorn

BOT_TOKEN = os.environ["BOT_TOKEN"]
API_KEY = os.environ["API_KEY"]

VERIFIED_FILE = "verified.json"

def load_verified():
    try:
        with open(VERIFIED_FILE, "r") as f:
            return set(json.load(f))
    except FileNotFoundError:
        return set()

def save_verified():
    with open(VERIFIED_FILE, "w") as f:
        json.dump(list(verified), f)

# discord usernames (lowercase) that pressed Verify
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
        save_verified()
        await interaction.response.send_message(
            f"You are verified as **{name}**. You can enter the game now.",
            ephemeral=True,
        )


@bot.event
async def on_ready():
    bot.add_view(VerifyView())
    print("Bot ready as", bot.user)


@bot.command()
@commands.has_permissions(administrator=True)
async def setupverify(ctx):
    await ctx.send("Click the button to verify.", view=VerifyView())


app = FastAPI()


@app.get("/check/{name}")
async def check(name: str, x_api_key: str = Header(None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=403, detail="forbidden")
    return {"verified": name.lower() in verified}


from fastapi.responses import RedirectResponse

@app.get("/auth/discord/start")
async def discord_start():
    return RedirectResponse(url="https://discord.gg/uNdrganRT")


async def main():
    config = uvicorn.Config(app, host="0.0.0.0", port=8000, log_level="info")
    server = uvicorn.Server(config)
    await asyncio.gather(server.serve(), bot.start(BOT_TOKEN))


asyncio.run(main())
