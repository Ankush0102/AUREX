
from sqlalchemy import text

from app.core.database import engine


def test_database_connection():
    with engine.connect() as connection:
        result = connection.execute(
            text("SELECT current_database(), current_user")
        )

        database_name, database_user = result.one()

        print("Database connection successful!")
        print(f"Database: {database_name}")
        print(f"User: {database_user}")


if __name__ == "__main__":
    test_database_connection()
