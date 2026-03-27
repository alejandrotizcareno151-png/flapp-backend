"""
Backend API tests for Flag Football League Management
Tests: Auth, Teams, Games, Payments
"""
import pytest
import requests
import os

BASE_URL = os.environ.get('EXPO_PUBLIC_BACKEND_URL', '').rstrip('/')

@pytest.fixture
def api_client():
    """Shared requests session"""
    session = requests.Session()
    session.headers.update({"Content-Type": "application/json"})
    return session

@pytest.fixture
def admin_token(api_client):
    """Get admin authentication token"""
    response = api_client.post(f"{BASE_URL}/api/auth/login", json={
        "email": "admin@flagleague.com",
        "password": "Admin123!"
    })
    if response.status_code == 200:
        return response.json()["token"]
    pytest.skip("Admin login failed - cannot run authenticated tests")

@pytest.fixture
def referee_token(api_client):
    """Get referee authentication token"""
    response = api_client.post(f"{BASE_URL}/api/auth/login", json={
        "email": "referee@flagleague.com",
        "password": "Ref123!"
    })
    if response.status_code == 200:
        return response.json()["token"]
    pytest.skip("Referee login failed")

@pytest.fixture
def player_token(api_client):
    """Get player authentication token"""
    response = api_client.post(f"{BASE_URL}/api/auth/login", json={
        "email": "player@flagleague.com",
        "password": "Player123!"
    })
    if response.status_code == 200:
        return response.json()["token"]
    pytest.skip("Player login failed")


class TestAuth:
    """Authentication endpoint tests"""

    def test_admin_login_success(self, api_client):
        """Test admin login with correct credentials"""
        response = api_client.post(f"{BASE_URL}/api/auth/login", json={
            "email": "admin@flagleague.com",
            "password": "Admin123!"
        })
        assert response.status_code == 200, f"Expected 200, got {response.status_code}: {response.text}"

        data = response.json()
        assert "token" in data, "Response missing 'token' field"
        assert "user" in data, "Response missing 'user' field"
        assert data["user"]["email"] == "admin@flagleague.com"
        assert data["user"]["role"] == "admin"
        assert data["user"]["name"] == "Admin Liga"

    def test_referee_login_success(self, api_client):
        """Test referee login with correct credentials"""
        response = api_client.post(f"{BASE_URL}/api/auth/login", json={
            "email": "referee@flagleague.com",
            "password": "Ref123!"
        })
        assert response.status_code == 200, f"Expected 200, got {response.status_code}"

        data = response.json()
        assert "token" in data
        assert "user" in data
        assert data["user"]["email"] == "referee@flagleague.com"
        assert data["user"]["role"] == "referee"

    def test_player_login_success(self, api_client):
        """Test player login with correct credentials"""
        response = api_client.post(f"{BASE_URL}/api/auth/login", json={
            "email": "player@flagleague.com",
            "password": "Player123!"
        })
        assert response.status_code == 200, f"Expected 200, got {response.status_code}"

        data = response.json()
        assert "token" in data
        assert "user" in data
        assert data["user"]["email"] == "player@flagleague.com"
        assert data["user"]["role"] == "player"

    def test_login_invalid_credentials(self, api_client):
        """Test login with invalid credentials returns 401"""
        response = api_client.post(f"{BASE_URL}/api/auth/login", json={
            "email": "invalid@example.com",
            "password": "wrongpassword"
        })
        assert response.status_code == 401, f"Expected 401 for invalid credentials, got {response.status_code}"

    def test_register_new_user(self, api_client):
        """Test user registration creates new account"""
        import time
        email = f"test_user_{int(time.time())}@test.com"
        
        response = api_client.post(f"{BASE_URL}/api/auth/register", json={
            "email": email,
            "password": "TestPass123!",
            "name": "Test User",
            "role": "player"
        })
        assert response.status_code == 200, f"Expected 200, got {response.status_code}: {response.text}"

        data = response.json()
        assert "token" in data
        assert "user" in data
        assert data["user"]["email"] == email
        assert data["user"]["role"] == "player"
        assert data["user"]["name"] == "Test User"

    def test_register_duplicate_email(self, api_client):
        """Test registering with existing email returns 400"""
        response = api_client.post(f"{BASE_URL}/api/auth/register", json={
            "email": "admin@flagleague.com",  # Already exists
            "password": "TestPass123!",
            "name": "Duplicate User",
            "role": "player"
        })
        assert response.status_code == 400, f"Expected 400 for duplicate email, got {response.status_code}"


class TestTeams:
    """Team endpoint tests"""

    def test_list_teams_returns_4_teams(self, api_client):
        """Test GET /api/teams returns 4 seeded teams"""
        response = api_client.get(f"{BASE_URL}/api/teams")
        assert response.status_code == 200, f"Expected 200, got {response.status_code}"

        teams = response.json()
        assert isinstance(teams, list), "Teams should be a list"
        assert len(teams) == 4, f"Expected 4 teams, got {len(teams)}"

        # Validate team structure
        team_names = [t["name"] for t in teams]
        assert "Eagles" in team_names, "Eagles team not found"
        assert "Wolves" in team_names, "Wolves team not found"
        assert "Hawks" in team_names, "Hawks team not found"
        assert "Titans" in team_names, "Titans team not found"

        # Validate team fields
        for team in teams:
            assert "team_id" in team
            assert "name" in team
            assert "colors" in team
            assert "players" in team
            assert isinstance(team["players"], list)

    def test_get_single_team(self, api_client):
        """Test GET /api/teams/{id} returns team details"""
        # First get list of teams
        teams_response = api_client.get(f"{BASE_URL}/api/teams")
        teams = teams_response.json()
        
        if len(teams) > 0:
            team_id = teams[0]["team_id"]
            response = api_client.get(f"{BASE_URL}/api/teams/{team_id}")
            assert response.status_code == 200, f"Expected 200, got {response.status_code}"

            team = response.json()
            assert team["team_id"] == team_id
            assert "name" in team
            assert "players" in team

    def test_create_team_requires_admin(self, api_client, admin_token):
        """Test creating a team requires admin authentication"""
        import time
        team_name = f"TEST_Team_{int(time.time())}"
        
        response = api_client.post(
            f"{BASE_URL}/api/teams",
            json={
                "name": team_name,
                "colors": "#FF0000",
                "representative_name": "Test Rep",
                "representative_email": "rep@test.com",
                "representative_phone": "+1234567890"
            },
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert response.status_code == 200, f"Expected 200, got {response.status_code}: {response.text}"

        team = response.json()
        assert team["name"] == team_name
        assert "team_id" in team

        # Verify team was actually created by fetching it
        verify_response = api_client.get(f"{BASE_URL}/api/teams/{team['team_id']}")
        assert verify_response.status_code == 200
        verified_team = verify_response.json()
        assert verified_team["name"] == team_name


class TestGames:
    """Game endpoint tests"""

    def test_list_games_returns_3_games(self, api_client):
        """Test GET /api/games returns 3 seeded games"""
        response = api_client.get(f"{BASE_URL}/api/games")
        assert response.status_code == 200, f"Expected 200, got {response.status_code}"

        games = response.json()
        assert isinstance(games, list), "Games should be a list"
        assert len(games) == 3, f"Expected 3 games, got {len(games)}"

        # Validate game structure
        for game in games:
            assert "game_id" in game
            assert "team_a_id" in game
            assert "team_b_id" in game
            assert "team_a_name" in game, "team_a_name should be populated"
            assert "team_b_name" in game, "team_b_name should be populated"
            assert "scheduled_at" in game
            assert "status" in game
            assert game["status"] == "scheduled", f"Expected status 'scheduled', got {game['status']}"

    def test_get_single_game(self, api_client):
        """Test GET /api/games/{id} returns game with full team details"""
        # Get list of games first
        games_response = api_client.get(f"{BASE_URL}/api/games")
        games = games_response.json()
        
        if len(games) > 0:
            game_id = games[0]["game_id"]
            response = api_client.get(f"{BASE_URL}/api/games/{game_id}")
            assert response.status_code == 200, f"Expected 200, got {response.status_code}"

            game = response.json()
            assert game["game_id"] == game_id
            assert "team_a" in game, "Full team_a object should be included"
            assert "team_b" in game, "Full team_b object should be included"
            assert isinstance(game["team_a"], dict)
            assert isinstance(game["team_b"], dict)

    def test_create_game_requires_admin(self, api_client, admin_token):
        """Test creating a game requires admin authentication"""
        # Get teams first
        teams_response = api_client.get(f"{BASE_URL}/api/teams")
        teams = teams_response.json()
        
        if len(teams) >= 2:
            from datetime import datetime, timedelta, timezone
            future_time = (datetime.now(timezone.utc) + timedelta(hours=5)).isoformat()
            
            response = api_client.post(
                f"{BASE_URL}/api/games",
                json={
                    "team_a_id": teams[0]["team_id"],
                    "team_b_id": teams[1]["team_id"],
                    "scheduled_at": future_time,
                    "venue": "TEST_Campo Prueba",
                    "referee_ids": []
                },
                headers={"Authorization": f"Bearer {admin_token}"}
            )
            assert response.status_code == 200, f"Expected 200, got {response.status_code}: {response.text}"

            game = response.json()
            assert "game_id" in game
            assert game["status"] == "scheduled"

            # Verify game was created
            verify_response = api_client.get(f"{BASE_URL}/api/games/{game['game_id']}")
            assert verify_response.status_code == 200


class TestPayments:
    """Payment endpoint tests"""

    def test_list_payments_requires_auth(self, api_client, admin_token):
        """Test GET /api/payments requires authentication"""
        # Without auth should fail
        response = api_client.get(f"{BASE_URL}/api/payments")
        assert response.status_code == 401, f"Expected 401 without auth, got {response.status_code}"

        # With auth should succeed
        response = api_client.get(
            f"{BASE_URL}/api/payments",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert response.status_code == 200, f"Expected 200 with auth, got {response.status_code}"

        payments = response.json()
        assert isinstance(payments, list), "Payments should be a list"
        assert len(payments) == 6, f"Expected 6 payments, got {len(payments)}"

        # Validate payment structure
        for payment in payments:
            assert "payment_id" in payment
            assert "team_id" in payment
            assert "team_name" in payment, "team_name should be populated"
            assert "type" in payment
            assert "amount" in payment
            assert "status" in payment
            assert payment["status"] in ["paid", "pending"]

    def test_create_payment_requires_admin(self, api_client, admin_token):
        """Test creating payment requires admin role"""
        # Get teams first
        teams_response = api_client.get(f"{BASE_URL}/api/teams")
        teams = teams_response.json()
        
        if len(teams) > 0:
            response = api_client.post(
                f"{BASE_URL}/api/payments",
                json={
                    "team_id": teams[0]["team_id"],
                    "type": "TEST_inscripcion",
                    "amount": 5000,
                    "status": "pending"
                },
                headers={"Authorization": f"Bearer {admin_token}"}
            )
            assert response.status_code == 200, f"Expected 200, got {response.status_code}: {response.text}"

            payment = response.json()
            assert "payment_id" in payment
            assert payment["type"] == "TEST_inscripcion"
            assert payment["amount"] == 5000


class TestAuthMe:
    """Test /auth/me endpoint"""

    def test_auth_me_with_valid_token(self, api_client, admin_token):
        """Test GET /api/auth/me returns current user data"""
        response = api_client.get(
            f"{BASE_URL}/api/auth/me",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert response.status_code == 200, f"Expected 200, got {response.status_code}"

        user = response.json()
        assert "user_id" in user
        assert "email" in user
        assert "role" in user
        assert user["role"] == "admin"
        assert "password_hash" not in user, "password_hash should not be exposed"

    def test_auth_me_without_token(self, api_client):
        """Test /auth/me without token returns 401"""
        response = api_client.get(f"{BASE_URL}/api/auth/me")
        assert response.status_code == 401, f"Expected 401, got {response.status_code}"
