
import os
from urllib.parse import quote_plus

from dotenv import load_dotenv

load_dotenv()


class Config:
    # Flask security
    SECRET_KEY = os.getenv("SECRET_KEY")

    # PostgreSQL database configuration
    DB_USER = quote_plus(os.getenv("DB_USER", "postgres"))
    DB_PASSWORD = quote_plus(os.getenv("DB_PASSWORD", ""))
    DB_HOST = os.getenv("DB_HOST", "localhost")
    DB_PORT = os.getenv("DB_PORT", "5432")
    DB_NAME = os.getenv("DB_NAME", "infrastructure_platform")

    SQLALCHEMY_DATABASE_URI = (
        f"postgresql+psycopg2://{DB_USER}:{DB_PASSWORD}"
        f"@{DB_HOST}:{DB_PORT}/{DB_NAME}"
    )

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Splunk HTTP Event Collector configuration
    SPLUNK_HEC_URL = os.getenv("SPLUNK_HEC_URL")
    SPLUNK_HEC_TOKEN = os.getenv("SPLUNK_HEC_TOKEN")

    # Splunk Management REST API configuration
    SPLUNK_REST_URL = os.getenv(
        "SPLUNK_REST_URL",
        "https://127.0.0.1:8089"
    )

    SPLUNK_REST_USERNAME = os.getenv("SPLUNK_REST_USERNAME")
    SPLUNK_REST_PASSWORD = os.getenv("SPLUNK_REST_PASSWORD")

    # Temporary development setting for Splunk's self-signed certificate.
    # Enable certificate verification when a trusted certificate is configured.
    SPLUNK_REST_VERIFY_SSL = (
        os.getenv("SPLUNK_REST_VERIFY_SSL", "false").lower() == "true"
    )

    SPLUNK_REST_TIMEOUT = int(
        os.getenv("SPLUNK_REST_TIMEOUT", "30")
    )
