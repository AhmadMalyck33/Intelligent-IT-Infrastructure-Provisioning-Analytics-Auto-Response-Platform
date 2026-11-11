
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate


# PostgreSQL database extension
db = SQLAlchemy()

# Database schema migration extension
migrate = Migrate()
