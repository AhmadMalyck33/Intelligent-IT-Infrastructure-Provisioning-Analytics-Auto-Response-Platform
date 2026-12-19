
import ipaddress
import re
from urllib.parse import urlsplit

import requests
from flask import current_app


SEARCH_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$")


class SplunkService:
    """
    Handles communication between the Flask backend
    and the Splunk Management REST API.
    """

    @classmethod
    def _get_session(cls):
        """Create an authenticated Splunk REST API session."""

        username = current_app.config.get("SPLUNK_REST_USERNAME")
        password = current_app.config.get("SPLUNK_REST_PASSWORD")

        if not username or not password:
            raise RuntimeError(
                "Splunk REST API credentials are not configured."
            )

        session = requests.Session()
        session.auth = (username, password)
        session.verify = cls._get_tls_verify_setting()

        return session

    @staticmethod
    def _get_tls_verify_setting():
        """Return the configured CA bundle, with verification always enabled."""

        ca_bundle = current_app.config.get("SPLUNK_TLS_CA_BUNDLE")
        if ca_bundle:
            return ca_bundle

        return True

    @staticmethod
    def validate_service_url(url, service_name):
        """Require HTTPS, except for services hosted on loopback."""

        invalid_message = (
            f"{service_name} URL must be an absolute HTTPS URL or a "
            "loopback HTTP URL."
        )
        if (
            not isinstance(url, str)
            or not url
            or url != url.strip()
            or any(character.isspace() for character in url)
        ):
            raise RuntimeError(invalid_message)

        try:
            parsed = urlsplit(url)
            hostname = parsed.hostname
            parsed.port
        except ValueError as error:
            raise RuntimeError(invalid_message) from error

        if (
            parsed.scheme not in {"https", "http"}
            or not parsed.netloc
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(invalid_message)

        if parsed.scheme == "http":
            try:
                is_loopback = ipaddress.ip_address(hostname).is_loopback
            except ValueError:
                is_loopback = hostname.lower() == "localhost"
            if not is_loopback:
                raise RuntimeError(invalid_message)

        return url

    @staticmethod
    def _get_base_url():
        """Return the configured Splunk management URL."""

        base_url = current_app.config.get("SPLUNK_REST_URL")

        if not base_url:
            raise RuntimeError("Splunk REST API URL is not configured.")

        SplunkService.validate_service_url(base_url, "Splunk REST")
        return base_url.rstrip("/")

    @staticmethod
    def _get_timeout():
        return current_app.config.get("SPLUNK_REST_TIMEOUT", 30)

    @classmethod
    def check_connection(cls):
        """Check Splunk availability and retrieve server information."""

        session = cls._get_session()
        url = f"{cls._get_base_url()}/services/server/info"

        try:
            response = session.get(
                url,
                params={"output_mode": "json"},
                timeout=cls._get_timeout()
            )

            response.raise_for_status()

            data = response.json()
            entries = data.get("entry", [])

            if not entries:
                raise RuntimeError(
                    "Splunk returned no server information."
                )

            content = entries[0].get("content", {})

            return {
                "connected": True,
                "server_name": content.get("serverName"),
                "version": content.get("version"),
                "health": content.get("health_info"),
            }

        finally:
            session.close()

    @classmethod
    def create_search_job(cls, search_query):
        """Submit an SPL query and return its search job ID."""

        if not isinstance(search_query, str) or not search_query.strip():
            raise ValueError("A valid SPL search query is required.")

        session = cls._get_session()
        url = f"{cls._get_base_url()}/services/search/jobs"

        try:
            response = session.post(
                url,
                data={
                    "search": search_query.strip(),
                    "output_mode": "json"
                },
                timeout=cls._get_timeout()
            )

            response.raise_for_status()

            data = response.json()
            sid = data.get("sid")

            if not sid:
                raise RuntimeError(
                    "Splunk did not return a search job ID."
                )

            return {"sid": sid}

        finally:
            session.close()

    @classmethod
    def get_search_job(cls, sid):
        """Retrieve the status of an existing search job."""

        if (
            not isinstance(sid, str)
            or SEARCH_ID_PATTERN.fullmatch(sid) is None
        ):
            raise ValueError("A valid Splunk search ID is required.")

        session = cls._get_session()
        url = f"{cls._get_base_url()}/services/search/jobs/{sid}"

        try:
            response = session.get(
                url,
                params={"output_mode": "json"},
                timeout=cls._get_timeout()
            )

            response.raise_for_status()

            data = response.json()
            entries = data.get("entry", [])

            if not entries:
                raise RuntimeError("Splunk search job was not found.")

            content = entries[0].get("content", {})

            return {
                "sid": sid,
                "dispatch_state": content.get("dispatchState"),
                "is_done": content.get("isDone"),
                "result_count": content.get("resultCount"),
            }

        finally:
            session.close()

    @classmethod
    def get_search_results(cls, sid, count=100):
        """Retrieve completed search results in JSON format."""

        if (
            not isinstance(sid, str)
            or SEARCH_ID_PATTERN.fullmatch(sid) is None
        ):
            raise ValueError("A valid Splunk search ID is required.")

        if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= 1000:
            raise ValueError("Result count must be between 1 and 1000.")

        session = cls._get_session()
        url = (
            f"{cls._get_base_url()}/services/search/jobs/"
            f"{sid}/results"
        )

        try:
            response = session.get(
                url,
                params={
                    "output_mode": "json",
                    "count": count
                },
                timeout=cls._get_timeout()
            )

            response.raise_for_status()

            return response.json().get("results", [])

        finally:
            session.close()
