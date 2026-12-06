from typing import List
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from database import Base, engine, get_db
from models import (Credentials, Person, PersonCreate, PersonResponse,
                    TokenResponse, User)
from security import creer_jeton, hacher, utilisateur, verifier

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Contact API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------- Authentification (routes publiques) ----------

@app.post("/register", response_model=TokenResponse)
def register(d: Credentials, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == d.username).first():
        raise HTTPException(status_code=400, detail="Cet identifiant existe déjà")
    db.add(User(username=d.username, password_hash=hacher(d.password)))
    db.commit()
    return {"token": creer_jeton(d.username)}


@app.post("/login", response_model=TokenResponse)
def login(d: Credentials, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == d.username).first()
    if user is None or not verifier(d.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Identifiants invalides")
    return {"token": creer_jeton(d.username)}


# ---------- Contacts (routes protégées par le jeton) ----------

@app.put("/personnes/{pid}", response_model=PersonResponse)
def modifier(pid: int, data: PersonCreate,
             db: Session = Depends(get_db), user: str = Depends(utilisateur)):
    p = db.get(Person, pid)
    if p is None:
        raise HTTPException(status_code=404, detail="Personne non trouvée")
    existe = (db.query(Person)
                .filter(Person.telephone == data.telephone, Person.id != pid)
                .first())
    if existe:
        raise HTTPException(status_code=400,
                            detail="Ce numéro de téléphone existe déjà")
    p.nom, p.prenom, p.telephone = data.nom, data.prenom, data.telephone
    db.commit()
    db.refresh(p)
    return p



@app.post("/personnes", response_model=PersonResponse)
def create_person(person: PersonCreate, db: Session = Depends(get_db),
                  user: str = Depends(utilisateur)):
    existe = db.query(Person).filter(Person.telephone == person.telephone).first()
    if existe:
        raise HTTPException(status_code=400,
                            detail="Ce numéro de téléphone existe déjà")
    db_person = Person(**person.model_dump())
    db.add(db_person)
    db.commit()
    db.refresh(db_person)
    return db_person


@app.get("/personnes", response_model=List[PersonResponse])
def get_persons(db: Session = Depends(get_db), user: str = Depends(utilisateur)):
    return db.query(Person).all()


@app.get("/personnes/{person_id}", response_model=PersonResponse)
def get_person(person_id: int, db: Session = Depends(get_db),
               user: str = Depends(utilisateur)):
    person = db.get(Person, person_id)
    if person is None:
        raise HTTPException(status_code=404, detail="Personne non trouvée")
    return person


@app.delete("/personnes/{person_id}")
def delete_person(person_id: int, db: Session = Depends(get_db),
                  user: str = Depends(utilisateur)):
    person = db.get(Person, person_id)
    if person is None:
        raise HTTPException(status_code=404, detail="Personne non trouvée")
    db.delete(person)
    db.commit()
    return {"message": "Personne supprimée avec succès"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)