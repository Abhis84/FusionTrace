import argparse
from getpass import getpass

from sqlalchemy import select
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from .config import get_settings
from .models import AuditLog, Role, User
from .security import hash_password

settings = get_settings()
sync_url = settings.database_url.replace("sqlite+aiosqlite://", "sqlite://", 1).replace("postgresql+psycopg://", "postgresql://", 1)
sync_engine = create_engine(sync_url, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=sync_engine, autoflush=False, expire_on_commit=False)


def create_admin(email: str, full_name: str) -> None:
    password = getpass("Administrator password (12+ characters): ")
    if len(password) < 12:
        raise SystemExit("Password must be at least 12 characters")
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.role == "administrator", User.is_active.is_(True))):
            raise SystemExit("An active administrator already exists")
        if db.scalar(select(User.id).where(User.email == email.lower().strip())):
            raise SystemExit("An account with this email already exists")
        role = db.scalar(select(Role).where(Role.name == "administrator"))
        if not role:
            raise SystemExit("Database schema is not initialized; run `alembic upgrade head` first")
        user = User(email=email.lower().strip(), full_name=full_name.strip(), password_hash=hash_password(password), role="administrator")
        user.roles.append(role)
        db.add(user)
        db.flush()
        db.add(AuditLog(actor_id=user.id, action="admin.bootstrap", object_type="user", object_id=user.id, details={}))
        db.commit()
    print(f"Administrator account created for {email}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="fusiontrace")
    commands = parser.add_subparsers(dest="command", required=True)
    bootstrap = commands.add_parser("create-admin", help="Create the initial administrator with an interactive password prompt")
    bootstrap.add_argument("--email", required=True)
    bootstrap.add_argument("--name", required=True)
    args = parser.parse_args()
    if args.command == "create-admin":
        create_admin(args.email, args.name)


if __name__ == "__main__":
    main()
