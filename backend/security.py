import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

# Le secret vient d'une variable d'environnement, jamais du code publié.
SECRET = os.environ.get("JWT_SECRET")
if not SECRET:
    SECRET = secrets.token_hex(32)
    print("ATTENTION : JWT_SECRET absent, secret temporaire généré "
          "(les jetons deviennent invalides au redémarrage).")

bearer = HTTPBearer(auto_error=False)


def hacher(mdp: str) -> str:
    return bcrypt.hashpw(mdp.encode(), bcrypt.gensalt()).decode()


def verifier(mdp: str, hache: str) -> bool:
    return bcrypt.checkpw(mdp.encode(), hache.encode())


def creer_jeton(user: str) -> str:
    exp = datetime.now(timezone.utc) + timedelta(hours=1)
    return jwt.encode({"sub": user, "exp": exp}, SECRET, algorithm="HS256")


def utilisateur(cred: Optional[HTTPAuthorizationCredentials] = Depends(bearer)) -> str:
    if cred is None:
        raise HTTPException(status_code=401, detail="Jeton manquant")
    try:
        data = jwt.decode(cred.credentials, SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Jeton invalide")
    return data["sub"]