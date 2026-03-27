from fastapi import FastAPI, APIRouter, HTTPException, WebSocket, WebSocketDisconnect, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field
from typing import List, Optional
from datetime import datetime, timezone, timedelta
from pathlib import Path
from dotenv import load_dotenv
import os
import uuid
import logging
import bcrypt
import jwt
import json
import httpx
import random
import string
import cloudinary
import cloudinary.uploader

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

MONGO_URL = os.environ['MONGO_URL']
DB_NAME = os.environ['DB_NAME']
JWT_SECRET = os.environ.get('JWT_SECRET', 'flapp_secret_key_2026_xyzab123')
JWT_ALGORITHM = 'HS256'
JWT_EXPIRE_DAYS = 7

cloudinary.config(
    cloud_name=os.environ.get('CLOUDINARY_CLOUD_NAME'),
    api_key=os.environ.get('CLOUDINARY_API_KEY'),
    api_secret=os.environ.get('CLOUDINARY_API_SECRET'),
    secure=True
)

client = AsyncIOMotorClient(MONGO_URL)
db = client[DB_NAME]
app = FastAPI()
api_router = APIRouter(prefix="/api")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ===================== HELPERS =====================

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())

def create_token(user_id: str, email: str, role: str) -> str:
    payload = {"user_id": user_id, "email": email, "role": role,
               "exp": datetime.now(timezone.utc) + timedelta(days=JWT_EXPIRE_DAYS)}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def generate_code(prefix: str, length: int = 6) -> str:
    chars = string.ascii_uppercase + string.digits
    code = ''.join(random.choices(chars, k=length))
    return f"{prefix}-{code}"

async def get_current_user(request: Request):
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user = await db.users.find_one({"user_id": payload["user_id"]}, {"_id": 0})
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

# ===================== WEBSOCKET MANAGER =====================

class ConnectionManager:
    def __init__(self):
        self.active: dict[str, list[WebSocket]] = {}

    async def connect(self, ws: WebSocket, game_id: str):
        await ws.accept()
        self.active.setdefault(game_id, []).append(ws)

    def disconnect(self, ws: WebSocket, game_id: str):
        if game_id in self.active:
            self.active[game_id] = [c for c in self.active[game_id] if c != ws]

    async def broadcast(self, game_id: str, data: dict):
        dead = []
        for ws in self.active.get(game_id, []):
            try:
                await ws.send_json(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws, game_id)

ws_manager = ConnectionManager()

# ===================== AUTH ROUTES =====================

@api_router.post("/auth/register-admin")
async def register_admin(request: Request):
    body = await request.json()
    email = body.get("email", "").strip()
    password = body.get("password", "")
    name = body.get("name", "").strip()
    league_name = body.get("league_name", "").strip()
    league_location = body.get("league_location", "").strip()

    if not email or not password or not name:
        raise HTTPException(status_code=400, detail="Nombre, email y contraseña requeridos")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Contraseña mínimo 6 caracteres")

    existing = await db.users.find_one({"email": email})
    if existing:
        raise HTTPException(status_code=400, detail="Email ya registrado")

    user_id = f"user_{uuid.uuid4().hex[:12]}"
    league_id = f"league_{uuid.uuid4().hex[:12]}"

    referee_code = generate_code("REF")
    player_code = generate_code("PLY")
    while await db.leagues.find_one({"referee_code": referee_code}):
        referee_code = generate_code("REF")
    while await db.leagues.find_one({"player_code": player_code}):
        player_code = generate_code("PLY")

    league = {
        "league_id": league_id,
        "name": league_name or "Mi Liga",
        "location": league_location or "",
        "owner_id": user_id,
        "referee_code": referee_code,
        "player_code": player_code,
        "staff": [],
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.leagues.insert_one(league)

    user = {
        "user_id": user_id, "email": email, "name": name,
        "password_hash": hash_password(password), "role": "admin",
        "league_id": league_id, "team_id": None, "picture": None,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.users.insert_one(user)

    token = create_token(user_id, email, "admin")
    user_resp = {k: v for k, v in user.items() if k not in ("_id", "password_hash")}
    league_resp = {k: v for k, v in league.items() if k != "_id"}
    return {"token": token, "user": user_resp, "league": league_resp}

@api_router.post("/auth/register-referee")
async def register_referee(request: Request):
    body = await request.json()
    email = body.get("email", "").strip()
    password = body.get("password", "")
    name = body.get("name", "").strip()
    code = body.get("code", "").strip().upper()

    if not email or not password or not name or not code:
        raise HTTPException(status_code=400, detail="Todos los campos son requeridos")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Contraseña mínimo 6 caracteres")

    existing = await db.users.find_one({"email": email})
    if existing:
        raise HTTPException(status_code=400, detail="Email ya registrado")

    league = await db.leagues.find_one({"referee_code": code}, {"_id": 0})
    if not league:
        raise HTTPException(status_code=400, detail="Código de árbitro inválido")

    user_id = f"user_{uuid.uuid4().hex[:12]}"
    user = {
        "user_id": user_id, "email": email, "name": name,
        "password_hash": hash_password(password), "role": "referee",
        "league_id": league["league_id"], "team_id": None, "picture": None,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.users.insert_one(user)

    token = create_token(user_id, email, "referee")
    user_resp = {k: v for k, v in user.items() if k not in ("_id", "password_hash")}
    return {"token": token, "user": user_resp, "league_name": league["name"]}

@api_router.post("/auth/register-player")
async def register_player(request: Request):
    body = await request.json()
    email = body.get("email", "").strip()
    password = body.get("password", "")
    name = body.get("name", "").strip()
    code = body.get("code", "").strip().upper()

    if not email or not password or not name or not code:
        raise HTTPException(status_code=400, detail="Todos los campos son requeridos")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Contraseña mínimo 6 caracteres")

    existing = await db.users.find_one({"email": email})
    if existing:
        raise HTTPException(status_code=400, detail="Email ya registrado")

    league = await db.leagues.find_one({"player_code": code}, {"_id": 0})
    if not league:
        raise HTTPException(status_code=400, detail="Código de jugador inválido")

    user_id = f"user_{uuid.uuid4().hex[:12]}"
    user = {
        "user_id": user_id, "email": email, "name": name,
        "password_hash": hash_password(password), "role": "player",
        "league_id": league["league_id"], "team_id": None, "picture": None,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.users.insert_one(user)

    token = create_token(user_id, email, "player")
    user_resp = {k: v for k, v in user.items() if k not in ("_id", "password_hash")}
    return {"token": token, "user": user_resp, "league_name": league["name"]}

@api_router.post("/auth/login")
async def login(request: Request):
    body = await request.json()
    user = await db.users.find_one({"email": body.get("email", "")}, {"_id": 0})
    if not user or not verify_password(body.get("password", ""), user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Credenciales inválidas")
    token = create_token(user["user_id"], user["email"], user["role"])
    user_resp = {k: v for k, v in user.items() if k != "password_hash"}
    return {"token": token, "user": user_resp}

@api_router.post("/auth/google-session")
async def google_session(request: Request):
    body = await request.json()
    session_id = body.get("session_id")
    if not session_id:
        raise HTTPException(status_code=400, detail="session_id required")
    async with httpx.AsyncClient() as http_client:
        resp = await http_client.get(
            "https://demobackend.emergentagent.com/auth/v1/env/oauth/session-data",
            headers={"X-Session-ID": session_id}
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Invalid session")
        session_data = resp.json()
    existing = await db.users.find_one({"email": session_data["email"]}, {"_id": 0})
    if existing:
        await db.users.update_one({"user_id": existing["user_id"]},
            {"$set": {"name": session_data["name"], "picture": session_data.get("picture")}})
        user = await db.users.find_one({"user_id": existing["user_id"]}, {"_id": 0})
    else:
        user_id = f"user_{uuid.uuid4().hex[:12]}"
        user = {"user_id": user_id, "email": session_data["email"], "name": session_data["name"],
                "picture": session_data.get("picture"), "role": "player",
                "league_id": None, "team_id": None,
                "created_at": datetime.now(timezone.utc).isoformat()}
        await db.users.insert_one(user)
    token = create_token(user["user_id"], user["email"], user["role"])
    user_resp = {k: v for k, v in user.items() if k not in ("_id", "password_hash")}
    return {"token": token, "user": user_resp}

@api_router.get("/auth/me")
async def get_me(user=Depends(get_current_user)):
    return {k: v for k, v in user.items() if k != "password_hash"}

@api_router.put("/auth/role")
async def update_role(request: Request, user=Depends(get_current_user)):
    body = await request.json()
    role = body.get("role")
    if role not in ("admin", "referee", "player"):
        raise HTTPException(status_code=400, detail="Invalid role")
    await db.users.update_one({"user_id": user["user_id"]}, {"$set": {"role": role}})
    new_token = create_token(user["user_id"], user["email"], role)
    return {"message": "Role updated", "role": role, "token": new_token}

# ===================== LEAGUE ROUTES =====================

@api_router.get("/leagues/my")
async def get_my_league(user=Depends(get_current_user)):
    if not user.get("league_id"):
        raise HTTPException(status_code=404, detail="No perteneces a ninguna liga")
    league = await db.leagues.find_one({"league_id": user["league_id"]}, {"_id": 0})
    if not league:
        raise HTTPException(status_code=404, detail="Liga no encontrada")
    return league

@api_router.put("/leagues/{league_id}")
async def update_league(league_id: str, request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    allowed = ["name", "location", "staff"]
    update = {k: v for k, v in body.items() if k in allowed}
    await db.leagues.update_one({"league_id": league_id}, {"$set": update})
    return await db.leagues.find_one({"league_id": league_id}, {"_id": 0})

@api_router.post("/leagues/{league_id}/regenerate-codes")
async def regenerate_codes(league_id: str, request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    code_type = body.get("type", "both")
    update = {}
    if code_type in ("referee", "both"):
        rc = generate_code("REF")
        while await db.leagues.find_one({"referee_code": rc}):
            rc = generate_code("REF")
        update["referee_code"] = rc
    if code_type in ("player", "both"):
        pc = generate_code("PLY")
        while await db.leagues.find_one({"player_code": pc}):
            pc = generate_code("PLY")
        update["player_code"] = pc
    await db.leagues.update_one({"league_id": league_id}, {"$set": update})
    return await db.leagues.find_one({"league_id": league_id}, {"_id": 0})

# ===================== TOURNAMENT ROUTES =====================

@api_router.get("/tournaments")
async def list_tournaments(league_id: Optional[str] = None):
    query = {}
    if league_id:
        query["league_id"] = league_id
    tournaments = await db.tournaments.find(query, {"_id": 0}).sort("created_at", -1).to_list(100)
    return tournaments

@api_router.get("/tournaments/{tournament_id}")
async def get_tournament(tournament_id: str):
    tournament = await db.tournaments.find_one({"tournament_id": tournament_id}, {"_id": 0})
    if not tournament:
        raise HTTPException(status_code=404, detail="Tournament not found")
    
    # Get stats
    games = await db.games.find({"tournament_id": tournament_id}, {"_id": 0}).to_list(500)
    teams_in_tournament = set()
    for g in games:
        if g.get("team_a_id"):
            teams_in_tournament.add(g["team_a_id"])
        if g.get("team_b_id"):
            teams_in_tournament.add(g["team_b_id"])
    
    tournament["stats"] = {
        "total_games": len(games),
        "completed_games": len([g for g in games if g.get("status") == "finished"]),
        "total_teams": len(teams_in_tournament)
    }
    return tournament

@api_router.post("/tournaments")
async def create_tournament(request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    
    name = body.get("name", "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="Tournament name required")
    
    tournament = {
        "tournament_id": f"tour_{uuid.uuid4().hex[:12]}",
        "name": name,
        "season": body.get("season", ""),
        "start_date": body.get("start_date"),
        "end_date": body.get("end_date"),
        "logo_url": body.get("logo_url"),
        "sponsors": body.get("sponsors", []),
        "league_id": user.get("league_id"),
        "status": body.get("status", "active"),  # draft, active, finished
        "format": body.get("format", "regular"),  # regular, playoffs, knockout
        "created_by": user["user_id"],
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.tournaments.insert_one(tournament)
    return {k: v for k, v in tournament.items() if k != "_id"}

@api_router.put("/tournaments/{tournament_id}")
async def update_tournament(tournament_id: str, request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    body = await request.json()
    allowed = ["name", "season", "start_date", "end_date", "logo_url", "sponsors", "status", "format"]
    update = {k: v for k, v in body.items() if k in allowed}
    
    if update:
        await db.tournaments.update_one({"tournament_id": tournament_id}, {"$set": update})
    
    return await db.tournaments.find_one({"tournament_id": tournament_id}, {"_id": 0})

@api_router.delete("/tournaments/{tournament_id}")
async def delete_tournament(tournament_id: str, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    # Check if tournament has games
    games_count = await db.games.count_documents({"tournament_id": tournament_id})
    if games_count > 0:
        raise HTTPException(status_code=400, detail=f"No se puede eliminar. El torneo tiene {games_count} juegos asociados")
    
    result = await db.tournaments.delete_one({"tournament_id": tournament_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Tournament not found")
    return {"message": "Tournament deleted"}

@api_router.get("/tournaments/{tournament_id}/standings")
async def get_tournament_standings(tournament_id: str):
    """Get standings for specific tournament"""
    games = await db.games.find(
        {"tournament_id": tournament_id, "status": "finished"},
        {"_id": 0}
    ).to_list(500)
    
    teams = await db.teams.find({}, {"_id": 0, "team_id": 1, "name": 1, "logo_url": 1, "colors": 1}).to_list(100)
    
    standings = {}
    for team in teams:
        standings[team["team_id"]] = {
            "team_id": team["team_id"],
            "name": team["name"],
            "logo_url": team.get("logo_url"),
            "colors": team.get("colors"),
            "played": 0, "won": 0, "lost": 0, "tied": 0,
            "points_for": 0, "points_against": 0, "diff": 0, "points": 0
        }
    
    for game in games:
        ta, tb = game.get("team_a_id"), game.get("team_b_id")
        sa, sb = game.get("score_a", 0), game.get("score_b", 0)
        
        if ta in standings:
            standings[ta]["played"] += 1
            standings[ta]["points_for"] += sa
            standings[ta]["points_against"] += sb
            if sa > sb:
                standings[ta]["won"] += 1
                standings[ta]["points"] += 3
            elif sa < sb:
                standings[ta]["lost"] += 1
            else:
                standings[ta]["tied"] += 1
                standings[ta]["points"] += 1
        
        if tb in standings:
            standings[tb]["played"] += 1
            standings[tb]["points_for"] += sb
            standings[tb]["points_against"] += sa
            if sb > sa:
                standings[tb]["won"] += 1
                standings[tb]["points"] += 3
            elif sb < sa:
                standings[tb]["lost"] += 1
            else:
                standings[tb]["tied"] += 1
                standings[tb]["points"] += 1
    
    for tid in standings:
        standings[tid]["diff"] = standings[tid]["points_for"] - standings[tid]["points_against"]
    
    # Only include teams that played at least one game
    active_standings = [s for s in standings.values() if s["played"] > 0]
    sorted_standings = sorted(active_standings, key=lambda x: (-x["points"], -x["diff"], -x["points_for"]))
    for i, s in enumerate(sorted_standings):
        s["rank"] = i + 1
    
    return sorted_standings

# ===================== OFFLINE SYNC FOR REFEREES =====================

@api_router.get("/referee/games")
async def get_referee_games(user=Depends(get_current_user)):
    """Get all games assigned to referee with full data for offline caching"""
    if user["role"] != "referee":
        raise HTTPException(status_code=403, detail="Referee only")
    
    games = await db.games.find(
        {"referee_id": user["user_id"]},
        {"_id": 0}
    ).sort("scheduled_at", 1).to_list(100)
    
    # Enrich with team data
    team_ids = set()
    for g in games:
        if g.get("team_a_id"):
            team_ids.add(g["team_a_id"])
        if g.get("team_b_id"):
            team_ids.add(g["team_b_id"])
    
    teams = await db.teams.find(
        {"team_id": {"$in": list(team_ids)}},
        {"_id": 0}
    ).to_list(None)
    teams_dict = {t["team_id"]: t for t in teams}
    
    for game in games:
        game["team_a_data"] = teams_dict.get(game.get("team_a_id"))
        game["team_b_data"] = teams_dict.get(game.get("team_b_id"))
    
    return {
        "games": games,
        "synced_at": datetime.now(timezone.utc).isoformat()
    }

@api_router.post("/referee/sync")
async def sync_referee_data(request: Request, user=Depends(get_current_user)):
    """Sync offline data from referee - handles batched stats and score updates"""
    if user["role"] != "referee":
        raise HTTPException(status_code=403, detail="Referee only")
    
    body = await request.json()
    offline_actions = body.get("actions", [])
    results = []
    
    for action in offline_actions:
        action_type = action.get("type")
        game_id = action.get("game_id")
        timestamp = action.get("timestamp")
        
        try:
            if action_type == "start_game":
                await db.games.update_one(
                    {"game_id": game_id},
                    {"$set": {"status": "in_progress", "started_at": timestamp}}
                )
                results.append({"action_id": action.get("action_id"), "status": "success"})
                
            elif action_type == "end_game":
                await db.games.update_one(
                    {"game_id": game_id},
                    {"$set": {
                        "status": "finished",
                        "ended_at": timestamp,
                        "score_a": action.get("score_a", 0),
                        "score_b": action.get("score_b", 0)
                    }}
                )
                results.append({"action_id": action.get("action_id"), "status": "success"})
                
            elif action_type == "add_stat":
                stat = {
                    "stat_id": action.get("stat_id", f"stat_{uuid.uuid4().hex[:8]}"),
                    "player_id": action.get("player_id"),
                    "team_id": action.get("team_id"),
                    "stat_type": action.get("stat_type"),
                    "timestamp": timestamp,
                    "synced_from_offline": True
                }
                await db.games.update_one(
                    {"game_id": game_id},
                    {"$push": {"stats": stat}}
                )
                
                # Update player stats
                if action.get("player_id"):
                    stat_field = f"players.$.stats.{action.get('stat_type')}s"
                    if action.get("stat_type") == "td_pass":
                        stat_field = "players.$.stats.td_passes"
                    elif action.get("stat_type") == "extra_point":
                        stat_field = "players.$.stats.extra_points"
                    elif action.get("stat_type") == "safety":
                        stat_field = "players.$.stats.safeties"
                    else:
                        stat_field = f"players.$.stats.{action.get('stat_type')}s"
                    
                    await db.teams.update_one(
                        {"players.player_id": action.get("player_id")},
                        {"$inc": {stat_field: 1}}
                    )
                
                results.append({"action_id": action.get("action_id"), "status": "success"})
                
            elif action_type == "update_score":
                await db.games.update_one(
                    {"game_id": game_id},
                    {"$set": {
                        "score_a": action.get("score_a", 0),
                        "score_b": action.get("score_b", 0)
                    }}
                )
                results.append({"action_id": action.get("action_id"), "status": "success"})
                
            elif action_type == "update_attendance":
                team_key = "team_a_attendance" if action.get("team") == "a" else "team_b_attendance"
                await db.games.update_one(
                    {"game_id": game_id},
                    {"$set": {team_key: action.get("attendance", [])}}
                )
                results.append({"action_id": action.get("action_id"), "status": "success"})
                
            else:
                results.append({"action_id": action.get("action_id"), "status": "unknown_action"})
                
        except Exception as e:
            results.append({"action_id": action.get("action_id"), "status": "error", "error": str(e)})
    
    return {
        "synced": len([r for r in results if r["status"] == "success"]),
        "failed": len([r for r in results if r["status"] != "success"]),
        "results": results,
        "synced_at": datetime.now(timezone.utc).isoformat()
    }

@api_router.get("/referee/game/{game_id}/offline-data")
async def get_game_offline_data(game_id: str, user=Depends(get_current_user)):
    """Get complete game data package for offline use"""
    if user["role"] != "referee":
        raise HTTPException(status_code=403, detail="Referee only")
    
    game = await db.games.find_one({"game_id": game_id}, {"_id": 0})
    if not game:
        raise HTTPException(status_code=404, detail="Game not found")
    
    # Get both teams with full roster
    teams = await db.teams.find(
        {"team_id": {"$in": [game.get("team_a_id"), game.get("team_b_id")]}},
        {"_id": 0}
    ).to_list(2)
    
    teams_dict = {t["team_id"]: t for t in teams}
    
    return {
        "game": game,
        "team_a": teams_dict.get(game.get("team_a_id")),
        "team_b": teams_dict.get(game.get("team_b_id")),
        "downloaded_at": datetime.now(timezone.utc).isoformat(),
        "offline_capable": True
    }

# ===================== TEAM ROUTES =====================

@api_router.get("/teams")
async def list_teams():
    return await db.teams.find({}, {"_id": 0}).to_list(100)

@api_router.post("/teams")
async def create_team(request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    team = {
        "team_id": f"team_{uuid.uuid4().hex[:12]}",
        "name": body.get("name", ""), "colors": body.get("colors"),
        "logo_url": None, "league_id": user.get("league_id"),
        "representative": {"name": body.get("representative_name"),
                           "email": body.get("representative_email"),
                           "phone": body.get("representative_phone")},
        "players": [], "staff": [],
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.teams.insert_one(team)
    return {k: v for k, v in team.items() if k != "_id"}

@api_router.get("/teams/{team_id}")
async def get_team(team_id: str):
    team = await db.teams.find_one({"team_id": team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    return team

@api_router.put("/teams/{team_id}")
async def update_team(team_id: str, request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    allowed = ["name", "colors", "logo_url", "representative", "staff"]
    update = {k: v for k, v in body.items() if k in allowed}
    await db.teams.update_one({"team_id": team_id}, {"$set": update})
    return await db.teams.find_one({"team_id": team_id}, {"_id": 0})

@api_router.delete("/teams/{team_id}")
async def delete_team(team_id: str, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    await db.teams.delete_one({"team_id": team_id})
    return {"message": "Team deleted"}

@api_router.post("/teams/{team_id}/players")
async def add_player(team_id: str, request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    player = {
        "player_id": f"player_{uuid.uuid4().hex[:12]}",
        "name": body.get("name", ""), "number": body.get("number", 0),
        "position": body.get("position"), "email": body.get("email"),
        "photo_url": body.get("photo_url"),
        "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0,
                  "td_passes": 0, "extra_points": 0, "safeties": 0}
    }
    await db.teams.update_one({"team_id": team_id}, {"$push": {"players": player}})
    return player

@api_router.delete("/teams/{team_id}/players/{player_id}")
async def remove_player(team_id: str, player_id: str, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    await db.teams.update_one({"team_id": team_id}, {"$pull": {"players": {"player_id": player_id}}})
    return {"message": "Player removed"}

# ===================== GAME ROUTES (N+1 FIXED) =====================

@api_router.get("/games")
async def list_games(status: Optional[str] = None, referee_id: Optional[str] = None):
    query = {}
    if status:
        query["status"] = status
    if referee_id:
        query["referee_ids"] = referee_id
    games = await db.games.find(query, {"_id": 0}).to_list(100)
    # Batch fetch teams (N+1 fix)
    team_ids = list(set([g.get("team_a_id") for g in games] + [g.get("team_b_id") for g in games]))
    teams = await db.teams.find({"team_id": {"$in": team_ids}}, {"_id": 0, "team_id": 1, "name": 1, "colors": 1}).to_list(None)
    teams_dict = {t["team_id"]: t for t in teams}
    for game in games:
        ta = teams_dict.get(game.get("team_a_id"), {})
        tb = teams_dict.get(game.get("team_b_id"), {})
        game["team_a_name"] = ta.get("name", "TBD")
        game["team_b_name"] = tb.get("name", "TBD")
        game["team_a_colors"] = ta.get("colors")
        game["team_b_colors"] = tb.get("colors")
    return games

@api_router.post("/games")
async def create_game(request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    game = {
        "game_id": f"game_{uuid.uuid4().hex[:12]}",
        "team_a_id": body.get("team_a_id"), "team_b_id": body.get("team_b_id"),
        "scheduled_at": body.get("scheduled_at"), "venue": body.get("venue"),
        "referee_ids": body.get("referee_ids", []),
        "league_id": user.get("league_id"),
        "status": "scheduled", "score_a": 0, "score_b": 0,
        "half": 1, "stats": [],
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.games.insert_one(game)
    return {k: v for k, v in game.items() if k != "_id"}

@api_router.get("/games/{game_id}")
async def get_game(game_id: str):
    game = await db.games.find_one({"game_id": game_id}, {"_id": 0})
    if not game:
        raise HTTPException(status_code=404, detail="Game not found")
    game["team_a"] = await db.teams.find_one({"team_id": game.get("team_a_id")}, {"_id": 0})
    game["team_b"] = await db.teams.find_one({"team_id": game.get("team_b_id")}, {"_id": 0})
    return game

@api_router.put("/games/{game_id}")
async def update_game(game_id: str, request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    allowed = ["scheduled_at", "venue", "referee_ids", "team_a_id", "team_b_id"]
    update = {k: v for k, v in body.items() if k in allowed}
    await db.games.update_one({"game_id": game_id}, {"$set": update})
    return await db.games.find_one({"game_id": game_id}, {"_id": 0})

@api_router.put("/games/{game_id}/status")
async def update_game_status(game_id: str, request: Request, user=Depends(get_current_user)):
    body = await request.json()
    status = body.get("status")
    update = {"status": status}
    if "half" in body:
        update["half"] = body["half"]
    await db.games.update_one({"game_id": game_id}, {"$set": update})
    game = await db.games.find_one({"game_id": game_id}, {"_id": 0})
    await ws_manager.broadcast(game_id, {"type": "status_change", "status": status, "game": game})
    return game

# ===================== STATS ROUTES =====================

@api_router.post("/games/{game_id}/stats")
async def add_stat(game_id: str, request: Request, user=Depends(get_current_user)):
    body = await request.json()
    stat = {
        "stat_id": f"stat_{uuid.uuid4().hex[:12]}", "game_id": game_id,
        "team_id": body.get("team_id"), "player_id": body.get("player_id"),
        "stat_type": body.get("stat_type"), "recorded_by": user["user_id"],
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
    await db.games.update_one({"game_id": game_id}, {"$push": {"stats": stat}})
    points = {"touchdown": 6, "extra_point": 1, "safety": 2}.get(body.get("stat_type"), 0)
    if points > 0:
        game = await db.games.find_one({"game_id": game_id}, {"_id": 0})
        score_field = "score_a" if body.get("team_id") == game.get("team_a_id") else "score_b"
        await db.games.update_one({"game_id": game_id}, {"$inc": {score_field: points}})
    stat_map = {"touchdown": "stats.touchdowns", "interception": "stats.interceptions",
                "sack": "stats.sacks", "td_pass": "stats.td_passes",
                "extra_point": "stats.extra_points", "safety": "stats.safeties"}
    if body.get("stat_type") in stat_map:
        await db.teams.update_one({"players.player_id": body.get("player_id")},
            {"$inc": {f"players.$.{stat_map[body.get('stat_type')]}": 1}})
    updated_game = await db.games.find_one({"game_id": game_id}, {"_id": 0})
    team = await db.teams.find_one({"team_id": body.get("team_id")}, {"_id": 0})
    player_name = "Unknown"
    if team:
        for p in team.get("players", []):
            if p["player_id"] == body.get("player_id"):
                player_name = p["name"]
                break
    await ws_manager.broadcast(game_id, {
        "type": "stat_added",
        "stat": {**stat, "player_name": player_name, "team_name": team["name"] if team else ""},
        "score_a": updated_game.get("score_a", 0), "score_b": updated_game.get("score_b", 0)
    })
    return stat

@api_router.get("/games/{game_id}/stats")
async def get_game_stats(game_id: str):
    game = await db.games.find_one({"game_id": game_id}, {"_id": 0})
    if not game:
        raise HTTPException(status_code=404, detail="Game not found")
    return {"stats": game.get("stats", []), "score_a": game.get("score_a", 0), "score_b": game.get("score_b", 0)}

@api_router.get("/players/{player_id}/stats")
async def get_player_stats(player_id: str):
    team = await db.teams.find_one({"players.player_id": player_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Player not found")
    for p in team.get("players", []):
        if p["player_id"] == player_id:
            return {"player": p, "team_name": team["name"], "team_id": team["team_id"]}
    raise HTTPException(status_code=404, detail="Player not found")

# ===================== PAYMENT ROUTES (N+1 FIXED) =====================

@api_router.get("/payments")
async def list_payments(user=Depends(get_current_user)):
    payments = await db.payments.find({}, {"_id": 0}).to_list(100)
    team_ids = list(set([p.get("team_id") for p in payments]))
    teams = await db.teams.find({"team_id": {"$in": team_ids}}, {"_id": 0, "team_id": 1, "name": 1}).to_list(None)
    teams_dict = {t["team_id"]: t["name"] for t in teams}
    for p in payments:
        p["team_name"] = teams_dict.get(p.get("team_id"), "Unknown")
    return payments

@api_router.post("/payments")
async def create_payment(request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    payment = {
        "payment_id": f"pay_{uuid.uuid4().hex[:12]}",
        "team_id": body.get("team_id"), "type": body.get("type"),
        "amount": body.get("amount", 0), "status": body.get("status", "pending"),
        "recorded_by": user["user_id"],
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.payments.insert_one(payment)
    return {k: v for k, v in payment.items() if k != "_id"}

@api_router.put("/payments/{payment_id}")
async def update_payment(payment_id: str, request: Request, user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    body = await request.json()
    update = {k: v for k, v in body.items() if k in ["status", "amount"]}
    await db.payments.update_one({"payment_id": payment_id}, {"$set": update})
    return await db.payments.find_one({"payment_id": payment_id}, {"_id": 0})

# ===================== USERS & UPLOAD =====================

@api_router.get("/users")
async def list_users(role: Optional[str] = None):
    query = {}
    if role:
        query["role"] = role
    return await db.users.find(query, {"_id": 0, "password_hash": 0}).to_list(100)

@api_router.post("/upload")
async def upload_image(request: Request, user=Depends(get_current_user)):
    body = await request.json()
    image_data = body.get("image")
    folder = body.get("folder", "flapp")
    if not image_data:
        raise HTTPException(status_code=400, detail="image field required")
    try:
        result = cloudinary.uploader.upload(image_data, folder=folder,
            resource_type="image", transformation=[{"quality": "auto", "fetch_format": "auto"}])
        return {"url": result["secure_url"], "public_id": result["public_id"],
                "width": result.get("width"), "height": result.get("height")}
    except Exception as e:
        logger.error(f"Upload error: {e}")
        raise HTTPException(status_code=500, detail=f"Upload failed: {str(e)}")

# ===================== STANDINGS (TABLA DE POSICIONES) =====================

@api_router.get("/standings")
async def get_standings(league_id: Optional[str] = None):
    """Calculate standings based on finished games"""
    query = {"status": "finished"}
    if league_id:
        query["league_id"] = league_id
    
    games = await db.games.find(query, {"_id": 0}).to_list(500)
    teams = await db.teams.find({}, {"_id": 0, "team_id": 1, "name": 1, "logo_url": 1, "colors": 1}).to_list(100)
    
    standings = {}
    for team in teams:
        standings[team["team_id"]] = {
            "team_id": team["team_id"],
            "name": team["name"],
            "logo_url": team.get("logo_url"),
            "colors": team.get("colors"),
            "played": 0, "won": 0, "lost": 0, "tied": 0,
            "points_for": 0, "points_against": 0, "diff": 0, "points": 0
        }
    
    for game in games:
        ta, tb = game.get("team_a_id"), game.get("team_b_id")
        sa, sb = game.get("score_a", 0), game.get("score_b", 0)
        
        if ta in standings:
            standings[ta]["played"] += 1
            standings[ta]["points_for"] += sa
            standings[ta]["points_against"] += sb
            if sa > sb:
                standings[ta]["won"] += 1
                standings[ta]["points"] += 3
            elif sa < sb:
                standings[ta]["lost"] += 1
            else:
                standings[ta]["tied"] += 1
                standings[ta]["points"] += 1
        
        if tb in standings:
            standings[tb]["played"] += 1
            standings[tb]["points_for"] += sb
            standings[tb]["points_against"] += sa
            if sb > sa:
                standings[tb]["won"] += 1
                standings[tb]["points"] += 3
            elif sb < sa:
                standings[tb]["lost"] += 1
            else:
                standings[tb]["tied"] += 1
                standings[tb]["points"] += 1
    
    for tid in standings:
        standings[tid]["diff"] = standings[tid]["points_for"] - standings[tid]["points_against"]
    
    sorted_standings = sorted(standings.values(), key=lambda x: (-x["points"], -x["diff"], -x["points_for"]))
    for i, s in enumerate(sorted_standings):
        s["rank"] = i + 1
    
    return sorted_standings

# ===================== PLAYER PROFILE & HISTORY =====================

@api_router.get("/players/{player_id}/profile")
async def get_player_profile(player_id: str):
    """Get full player profile with stats and game history"""
    team = await db.teams.find_one({"players.player_id": player_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Player not found")
    
    player = None
    for p in team.get("players", []):
        if p["player_id"] == player_id:
            player = p
            break
    
    if not player:
        raise HTTPException(status_code=404, detail="Player not found")
    
    # Get game history for this player
    games = await db.games.find(
        {"$or": [{"team_a_id": team["team_id"]}, {"team_b_id": team["team_id"]}], "status": "finished"},
        {"_id": 0}
    ).to_list(100)
    
    game_history = []
    total_stats = {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}
    
    # Get team names
    team_ids = set()
    for g in games:
        team_ids.add(g.get("team_a_id"))
        team_ids.add(g.get("team_b_id"))
    teams_data = await db.teams.find({"team_id": {"$in": list(team_ids)}}, {"_id": 0, "team_id": 1, "name": 1}).to_list(None)
    teams_dict = {t["team_id"]: t["name"] for t in teams_data}
    
    for game in games:
        player_stats_in_game = {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}
        for stat in game.get("stats", []):
            if stat.get("player_id") == player_id:
                st = stat.get("stat_type")
                if st == "touchdown":
                    player_stats_in_game["touchdowns"] += 1
                    total_stats["touchdowns"] += 1
                elif st == "interception":
                    player_stats_in_game["interceptions"] += 1
                    total_stats["interceptions"] += 1
                elif st == "sack":
                    player_stats_in_game["sacks"] += 1
                    total_stats["sacks"] += 1
                elif st == "td_pass":
                    player_stats_in_game["td_passes"] += 1
                    total_stats["td_passes"] += 1
                elif st == "extra_point":
                    player_stats_in_game["extra_points"] += 1
                    total_stats["extra_points"] += 1
                elif st == "safety":
                    player_stats_in_game["safeties"] += 1
                    total_stats["safeties"] += 1
        
        is_team_a = game.get("team_a_id") == team["team_id"]
        opponent_id = game.get("team_b_id") if is_team_a else game.get("team_a_id")
        team_score = game.get("score_a") if is_team_a else game.get("score_b")
        opponent_score = game.get("score_b") if is_team_a else game.get("score_a")
        result = "W" if team_score > opponent_score else ("L" if team_score < opponent_score else "T")
        
        game_history.append({
            "game_id": game["game_id"],
            "date": game.get("scheduled_at"),
            "opponent": teams_dict.get(opponent_id, "Unknown"),
            "result": result,
            "score": f"{team_score}-{opponent_score}",
            "stats": player_stats_in_game
        })
    
    return {
        "player": player,
        "team_id": team["team_id"],
        "team_name": team["name"],
        "total_stats": total_stats,
        "games_played": len(game_history),
        "game_history": sorted(game_history, key=lambda x: x["date"] or "", reverse=True)
    }

@api_router.put("/players/{player_id}/photo")
async def update_player_photo(player_id: str, request: Request, user=Depends(get_current_user)):
    """Update player photo"""
    body = await request.json()
    photo_url = body.get("photo_url")
    if not photo_url:
        raise HTTPException(status_code=400, detail="photo_url required")
    
    result = await db.teams.update_one(
        {"players.player_id": player_id},
        {"$set": {"players.$.photo_url": photo_url}}
    )
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Player not found")
    return {"message": "Photo updated", "photo_url": photo_url}

# ===================== LEADERS (TOP STATS) =====================

@api_router.get("/stats/leaders")
async def get_stat_leaders(stat_type: str = "touchdown", limit: int = 10):
    """Get top players by stat type"""
    teams = await db.teams.find({}, {"_id": 0, "team_id": 1, "name": 1, "players": 1}).to_list(100)
    
    stat_field = f"stats.{stat_type}s" if stat_type != "td_pass" else "stats.td_passes"
    if stat_type == "extra_point":
        stat_field = "stats.extra_points"
    elif stat_type == "safety":
        stat_field = "stats.safeties"
    elif stat_type == "touchdown":
        stat_field = "stats.touchdowns"
    elif stat_type == "interception":
        stat_field = "stats.interceptions"
    elif stat_type == "sack":
        stat_field = "stats.sacks"
    
    leaders = []
    for team in teams:
        for player in team.get("players", []):
            stats = player.get("stats", {})
            value = 0
            if stat_type == "touchdown":
                value = stats.get("touchdowns", 0)
            elif stat_type == "interception":
                value = stats.get("interceptions", 0)
            elif stat_type == "sack":
                value = stats.get("sacks", 0)
            elif stat_type == "td_pass":
                value = stats.get("td_passes", 0)
            elif stat_type == "extra_point":
                value = stats.get("extra_points", 0)
            elif stat_type == "safety":
                value = stats.get("safeties", 0)
            
            if value > 0:
                leaders.append({
                    "player_id": player["player_id"],
                    "name": player["name"],
                    "number": player.get("number"),
                    "position": player.get("position"),
                    "photo_url": player.get("photo_url"),
                    "team_id": team["team_id"],
                    "team_name": team["name"],
                    "value": value
                })
    
    return sorted(leaders, key=lambda x: -x["value"])[:limit]

# ===================== EXPORT DATA =====================

@api_router.get("/export/standings")
async def export_standings_data():
    """Get standings data formatted for PDF export"""
    standings = await get_standings()
    return {
        "title": "Tabla de Posiciones",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "standings": standings
    }

@api_router.get("/export/team/{team_id}")
async def export_team_data(team_id: str):
    """Get team data formatted for PDF export"""
    team = await db.teams.find_one({"team_id": team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    
    games = await db.games.find(
        {"$or": [{"team_a_id": team_id}, {"team_b_id": team_id}]},
        {"_id": 0}
    ).to_list(100)
    
    return {
        "title": f"Reporte - {team['name']}",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "team": team,
        "total_games": len(games),
        "players": team.get("players", [])
    }

@api_router.get("/export/finances")
async def export_finances_data(user=Depends(get_current_user)):
    """Get finances data formatted for PDF export"""
    payments = await list_payments(user)
    total = sum(p.get("amount", 0) for p in payments)
    paid = sum(p.get("amount", 0) for p in payments if p.get("status") == "paid")
    pending = sum(p.get("amount", 0) for p in payments if p.get("status") == "pending")
    
    return {
        "title": "Reporte Financiero",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "payments": payments,
        "summary": {"total": total, "paid": paid, "pending": pending}
    }

# ===================== PUSH NOTIFICATIONS =====================

EXPO_PUSH_URL = "https://exp.host/--/api/v2/push/send"

@api_router.post("/notifications/register")
async def register_push_token(request: Request, user=Depends(get_current_user)):
    """Register push notification token for user"""
    body = await request.json()
    token = body.get("token")
    if not token:
        raise HTTPException(status_code=400, detail="Token required")
    
    await db.users.update_one(
        {"user_id": user["user_id"]},
        {"$set": {"push_token": token, "push_token_updated": datetime.now(timezone.utc).isoformat()}}
    )
    return {"message": "Token registered"}

@api_router.delete("/notifications/unregister")
async def unregister_push_token(user=Depends(get_current_user)):
    """Remove push token from user"""
    await db.users.update_one(
        {"user_id": user["user_id"]},
        {"$unset": {"push_token": ""}}
    )
    return {"message": "Token removed"}

async def send_push_notification(tokens: List[str], title: str, body: str, data: dict = None):
    """Send push notification via Expo"""
    if not tokens:
        return
    
    messages = []
    for token in tokens:
        if token and token.startswith("ExponentPushToken"):
            message = {"to": token, "sound": "default", "title": title, "body": body}
            if data:
                message["data"] = data
            messages.append(message)
    
    if messages:
        async with httpx.AsyncClient() as client:
            try:
                await client.post(EXPO_PUSH_URL, json=messages, headers={"Content-Type": "application/json"})
            except Exception as e:
                logger.error(f"Push notification error: {e}")

@api_router.post("/notifications/send")
async def send_notification(request: Request, user=Depends(get_current_user)):
    """Send notification to specific users or roles (Admin only)"""
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    body = await request.json()
    title = body.get("title", "Flapp")
    message = body.get("message", "")
    target_role = body.get("role")  # 'referee', 'player', or None for all
    target_user_ids = body.get("user_ids", [])
    
    query = {"push_token": {"$exists": True, "$ne": None}}
    if user.get("league_id"):
        query["league_id"] = user["league_id"]
    if target_role:
        query["role"] = target_role
    if target_user_ids:
        query["user_id"] = {"$in": target_user_ids}
    
    users = await db.users.find(query, {"push_token": 1}).to_list(1000)
    tokens = [u["push_token"] for u in users if u.get("push_token")]
    
    await send_push_notification(tokens, title, message, body.get("data"))
    return {"message": f"Notification sent to {len(tokens)} users"}

@api_router.post("/notifications/game-reminder")
async def send_game_reminder(request: Request, user=Depends(get_current_user)):
    """Send game reminder to teams and referee"""
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    body = await request.json()
    game_id = body.get("game_id")
    
    game = await db.games.find_one({"game_id": game_id}, {"_id": 0})
    if not game:
        raise HTTPException(status_code=404, detail="Game not found")
    
    # Get referee token
    tokens = []
    if game.get("referee_id"):
        ref = await db.users.find_one({"user_id": game["referee_id"]}, {"push_token": 1})
        if ref and ref.get("push_token"):
            tokens.append(ref["push_token"])
    
    # Get all players from both teams
    teams = await db.teams.find(
        {"team_id": {"$in": [game.get("team_a_id"), game.get("team_b_id")]}},
        {"players.email": 1}
    ).to_list(2)
    
    emails = []
    for team in teams:
        for player in team.get("players", []):
            if player.get("email"):
                emails.append(player["email"])
    
    if emails:
        players = await db.users.find({"email": {"$in": emails}, "push_token": {"$exists": True}}, {"push_token": 1}).to_list(100)
        tokens.extend([p["push_token"] for p in players if p.get("push_token")])
    
    game_time = game.get("scheduled_at", "")
    title = "Recordatorio de Juego"
    message = f"{game.get('team_a_name', 'Equipo A')} vs {game.get('team_b_name', 'Equipo B')}"
    if game_time:
        try:
            dt = datetime.fromisoformat(game_time.replace('Z', '+00:00'))
            message += f" - {dt.strftime('%d/%m %H:%M')}"
        except:
            pass
    
    await send_push_notification(tokens, title, message, {"game_id": game_id, "type": "game_reminder"})
    return {"message": f"Reminder sent to {len(tokens)} users"}

# ===================== ANNOUNCEMENTS =====================

@api_router.get("/announcements")
async def list_announcements(user=Depends(get_current_user)):
    """List announcements for user's league"""
    query = {}
    if user.get("league_id"):
        query["$or"] = [{"league_id": user["league_id"]}, {"league_id": None}]
    
    announcements = await db.announcements.find(query, {"_id": 0}).sort("created_at", -1).to_list(50)
    return announcements

@api_router.post("/announcements")
async def create_announcement(request: Request, user=Depends(get_current_user)):
    """Create announcement (Admin only)"""
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    body = await request.json()
    title = body.get("title", "").strip()
    content = body.get("content", "").strip()
    priority = body.get("priority", "normal")  # normal, important, urgent
    target_role = body.get("target_role")  # referee, player, or None for all
    
    if not title or not content:
        raise HTTPException(status_code=400, detail="Title and content required")
    
    announcement = {
        "announcement_id": f"ann_{uuid.uuid4().hex[:12]}",
        "league_id": user.get("league_id"),
        "title": title,
        "content": content,
        "priority": priority,
        "target_role": target_role,
        "author_id": user["user_id"],
        "author_name": user.get("name", "Admin"),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "read_by": []
    }
    
    await db.announcements.insert_one(announcement)
    
    # Send push notification
    if body.get("send_notification", True):
        query = {"push_token": {"$exists": True, "$ne": None}}
        if user.get("league_id"):
            query["league_id"] = user["league_id"]
        if target_role:
            query["role"] = target_role
        
        users = await db.users.find(query, {"push_token": 1}).to_list(1000)
        tokens = [u["push_token"] for u in users if u.get("push_token")]
        
        icon = "🔔" if priority == "normal" else "⚠️" if priority == "important" else "🚨"
        await send_push_notification(tokens, f"{icon} {title}", content[:100], {"announcement_id": announcement["announcement_id"], "type": "announcement"})
    
    del announcement["_id"]
    return announcement

@api_router.put("/announcements/{announcement_id}/read")
async def mark_announcement_read(announcement_id: str, user=Depends(get_current_user)):
    """Mark announcement as read"""
    await db.announcements.update_one(
        {"announcement_id": announcement_id},
        {"$addToSet": {"read_by": user["user_id"]}}
    )
    return {"message": "Marked as read"}

@api_router.delete("/announcements/{announcement_id}")
async def delete_announcement(announcement_id: str, user=Depends(get_current_user)):
    """Delete announcement (Admin only)"""
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    result = await db.announcements.delete_one({"announcement_id": announcement_id, "league_id": user.get("league_id")})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Announcement not found")
    return {"message": "Deleted"}

# ===================== CALENDAR DATA =====================

@api_router.get("/calendar")
async def get_calendar_data(month: Optional[int] = None, year: Optional[int] = None, team_id: Optional[str] = None):
    """Get games formatted for calendar view"""
    now = datetime.now(timezone.utc)
    target_month = month or now.month
    target_year = year or now.year
    
    # Get start and end of month
    start_date = datetime(target_year, target_month, 1, tzinfo=timezone.utc)
    if target_month == 12:
        end_date = datetime(target_year + 1, 1, 1, tzinfo=timezone.utc)
    else:
        end_date = datetime(target_year, target_month + 1, 1, tzinfo=timezone.utc)
    
    query = {
        "scheduled_at": {
            "$gte": start_date.isoformat(),
            "$lt": end_date.isoformat()
        }
    }
    
    if team_id:
        query["$or"] = [{"team_a_id": team_id}, {"team_b_id": team_id}]
    
    games = await db.games.find(query, {"_id": 0}).sort("scheduled_at", 1).to_list(100)
    
    # Group by date
    calendar_data = {}
    for game in games:
        scheduled = game.get("scheduled_at", "")
        if scheduled:
            date_key = scheduled[:10]  # YYYY-MM-DD
            if date_key not in calendar_data:
                calendar_data[date_key] = []
            calendar_data[date_key].append({
                "game_id": game["game_id"],
                "team_a": game.get("team_a_name", "TBD"),
                "team_b": game.get("team_b_name", "TBD"),
                "time": scheduled[11:16] if len(scheduled) > 16 else "",
                "status": game.get("status", "scheduled"),
                "venue": game.get("venue"),
                "score_a": game.get("score_a"),
                "score_b": game.get("score_b")
            })
    
    return {
        "month": target_month,
        "year": target_year,
        "games": calendar_data
    }

# ===================== WEBSOCKET =====================

@api_router.websocket("/ws/game/{game_id}")
async def websocket_endpoint(websocket: WebSocket, game_id: str):
    await ws_manager.connect(websocket, game_id)
    try:
        while True:
            data = await websocket.receive_text()
            message = json.loads(data)
            await ws_manager.broadcast(game_id, message)
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, game_id)
    except Exception:
        ws_manager.disconnect(websocket, game_id)

# ===================== SEED DATA =====================

@api_router.post("/seed")
async def seed_data():
    existing = await db.leagues.find_one({})
    if existing:
        return {"message": "Data already seeded"}

    league_id = "league_demo001"
    league = {
        "league_id": league_id, "name": "Liga Flapp Demo",
        "location": "Ciudad de Mexico", "owner_id": "user_admin001",
        "referee_code": "REF-DEMO01", "player_code": "PLY-DEMO01",
        "staff": [{"name": "Staff Principal", "role": "Coordinador"}],
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.leagues.insert_one(league)

    teams_data = [
        {"team_id": "team_eagles001", "name": "Eagles", "colors": "#1E40AF", "logo_url": None,
         "league_id": league_id,
         "representative": {"name": "Carlos Martinez", "email": "carlos@eagles.com", "phone": "+52 555 123 4567"},
         "players": [
             {"player_id": "player_e01", "name": "Juan Perez", "number": 7, "position": "QB", "email": "juan@eagles.com", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
             {"player_id": "player_e02", "name": "Luis Garcia", "number": 21, "position": "WR", "email": "luis@eagles.com", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
             {"player_id": "player_e03", "name": "Pedro Lopez", "number": 15, "position": "DB", "email": "pedro@eagles.com", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
             {"player_id": "player_e04", "name": "Roberto Diaz", "number": 88, "position": "RB", "email": "roberto@eagles.com", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
             {"player_id": "player_e05", "name": "Miguel Torres", "number": 3, "position": "LB", "email": "miguel@eagles.com", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}}
         ], "staff": [{"name": "Coach Hernandez", "role": "Head Coach"}],
         "created_at": datetime.now(timezone.utc).isoformat()},
        {"team_id": "team_wolves002", "name": "Wolves", "colors": "#DC2626", "logo_url": None,
         "league_id": league_id,
         "representative": {"name": "Ana Rodriguez", "email": "ana@wolves.com", "phone": "+52 555 234 5678"},
         "players": [
             {"player_id": "player_w01", "name": "Diego Sanchez", "number": 10, "position": "QB", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
             {"player_id": "player_w02", "name": "Fernando Ruiz", "number": 22, "position": "WR", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
             {"player_id": "player_w03", "name": "Jose Ramirez", "number": 5, "position": "DB", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
         ], "staff": [{"name": "Coach Morales", "role": "Head Coach"}],
         "created_at": datetime.now(timezone.utc).isoformat()},
        {"team_id": "team_hawks003", "name": "Hawks", "colors": "#059669", "logo_url": None,
         "league_id": league_id,
         "representative": {"name": "Maria Lopez", "email": "maria@hawks.com", "phone": "+52 555 345 6789"},
         "players": [
             {"player_id": "player_h01", "name": "Carlos Vega", "number": 12, "position": "QB", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
             {"player_id": "player_h02", "name": "Ricardo Mendoza", "number": 4, "position": "WR", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
         ], "staff": [], "created_at": datetime.now(timezone.utc).isoformat()},
        {"team_id": "team_titans004", "name": "Titans", "colors": "#7C3AED", "logo_url": None,
         "league_id": league_id,
         "representative": {"name": "Jorge Herrera", "email": "jorge@titans.com", "phone": "+52 555 456 7890"},
         "players": [
             {"player_id": "player_t01", "name": "Alejandro Reyes", "number": 1, "position": "QB", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
             {"player_id": "player_t02", "name": "Daniel Jimenez", "number": 9, "position": "WR", "photo_url": None, "stats": {"touchdowns": 0, "interceptions": 0, "sacks": 0, "td_passes": 0, "extra_points": 0, "safeties": 0}},
         ], "staff": [], "created_at": datetime.now(timezone.utc).isoformat()},
    ]
    for t in teams_data:
        await db.teams.insert_one(t)

    await db.tournaments.insert_one({
        "tournament_id": "tour_main001", "name": "Liga Flapp 2026",
        "season": "Primavera 2026", "logo_url": None, "league_id": league_id,
        "sponsors": [], "status": "active", "created_by": "system",
        "created_at": datetime.now(timezone.utc).isoformat()
    })

    now = datetime.now(timezone.utc)
    for g in [
        {"game_id": "game_001", "team_a_id": "team_eagles001", "team_b_id": "team_wolves002",
         "scheduled_at": (now + timedelta(hours=2)).isoformat(), "venue": "Campo Norte",
         "referee_ids": ["user_ref001"], "league_id": league_id,
         "status": "scheduled", "score_a": 0, "score_b": 0, "half": 1, "stats": [], "created_at": now.isoformat()},
        {"game_id": "game_002", "team_a_id": "team_hawks003", "team_b_id": "team_titans004",
         "scheduled_at": (now + timedelta(hours=4)).isoformat(), "venue": "Campo Sur",
         "referee_ids": [], "league_id": league_id,
         "status": "scheduled", "score_a": 0, "score_b": 0, "half": 1, "stats": [], "created_at": now.isoformat()},
        {"game_id": "game_003", "team_a_id": "team_eagles001", "team_b_id": "team_hawks003",
         "scheduled_at": (now + timedelta(days=1, hours=2)).isoformat(), "venue": "Campo Norte",
         "referee_ids": [], "league_id": league_id,
         "status": "scheduled", "score_a": 0, "score_b": 0, "half": 1, "stats": [], "created_at": now.isoformat()},
    ]:
        await db.games.insert_one(g)

    for p in [
        {"payment_id": "pay_001", "team_id": "team_eagles001", "type": "inscripcion", "amount": 5000, "status": "paid", "recorded_by": "system", "created_at": now.isoformat()},
        {"payment_id": "pay_002", "team_id": "team_wolves002", "type": "inscripcion", "amount": 5000, "status": "pending", "recorded_by": "system", "created_at": now.isoformat()},
        {"payment_id": "pay_003", "team_id": "team_hawks003", "type": "inscripcion", "amount": 5000, "status": "paid", "recorded_by": "system", "created_at": now.isoformat()},
        {"payment_id": "pay_004", "team_id": "team_titans004", "type": "inscripcion", "amount": 5000, "status": "pending", "recorded_by": "system", "created_at": now.isoformat()},
    ]:
        await db.payments.insert_one(p)

    for u in [
        {"user_id": "user_admin001", "email": "admin@flapp.com", "name": "Admin Liga",
         "password_hash": hash_password("Admin123!"), "role": "admin",
         "league_id": league_id, "team_id": None, "picture": None},
        {"user_id": "user_ref001", "email": "referee@flapp.com", "name": "Arbitro Principal",
         "password_hash": hash_password("Ref123!"), "role": "referee",
         "league_id": league_id, "team_id": None, "picture": None},
        {"user_id": "user_player001", "email": "player@flapp.com", "name": "Juan Perez",
         "password_hash": hash_password("Player123!"), "role": "player",
         "league_id": league_id, "team_id": "team_eagles001", "picture": None},
    ]:
        u["created_at"] = datetime.now(timezone.utc).isoformat()
        if not await db.users.find_one({"email": u["email"]}):
            await db.users.insert_one(u)

    return {"message": "Seed data created", "referee_code": "REF-DEMO01", "player_code": "PLY-DEMO01"}

# ===================== APP CONFIG =====================

app.include_router(api_router)
app.add_middleware(CORSMiddleware, allow_credentials=True, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.on_event("startup")
async def startup():
    await db.users.create_index("user_id", unique=True)
    await db.users.create_index("email", unique=True)
    await db.teams.create_index("team_id", unique=True)
    await db.games.create_index("game_id", unique=True)
    await db.tournaments.create_index("tournament_id", unique=True)
    await db.payments.create_index("payment_id", unique=True)
    await db.leagues.create_index("league_id", unique=True)
    await db.leagues.create_index("referee_code", unique=True)
    await db.leagues.create_index("player_code", unique=True)
    logger.info("Flapp database indexes created")

@app.on_event("shutdown")
async def shutdown():
    client.close()
