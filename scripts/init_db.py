import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database import engine, Base, SessionLocal
from app.models import User
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def init():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        if not db.query(User).filter(User.username == "admin").first():
            admin = User(
                username="admin",
                email="admin@wardline.local",
                hashed_password=pwd_context.hash("changeme"),
                full_name="Administrator",
                role="admin",
            )
            db.add(admin)
            db.commit()
            print("Created default admin user: admin / changeme")
            print("Change the password after first login.")
        else:
            print("Admin user already exists.")
    finally:
        db.close()
    print("Database initialized.")

if __name__ == "__main__":
    init()
