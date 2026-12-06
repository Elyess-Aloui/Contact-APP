from sqlalchemy import Column, Integer, String
from pydantic import BaseModel, ConfigDict, Field
from database import Base


class Person(Base):
    __tablename__ = "persons"

    id = Column(Integer, primary_key=True, index=True)
    nom = Column(String, index=True)
    prenom = Column(String, index=True)
    telephone = Column(String, unique=True, index=True)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)


class PersonCreate(BaseModel):
    nom: str
    prenom: str
    telephone: str


class PersonResponse(BaseModel):
    id: int
    nom: str
    prenom: str
    telephone: str

    model_config = ConfigDict(from_attributes=True)


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=6, max_length=72)


class TokenResponse(BaseModel):
    token: str