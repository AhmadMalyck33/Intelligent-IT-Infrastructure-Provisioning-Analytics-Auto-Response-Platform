import requests
from flask import current_app

from app.services.splunk_service import SplunkService


class SplunkHecError(RuntimeError):
    pass


class SplunkHecService:
    """Send verified event records to the configured Splunk HEC input."""

    @classmethod
    def send_event(cls, event, host, timestamp):
        if not isinstance(event, dict):
            raise ValueError("A JSON event object is required.")

        url = current_app.config.get("SPLUNK_HEC_URL")
        token = current_app.config.get("SPLUNK_HEC_TOKEN")

        if not url and not token:
            return {"status": "not_configured"}

        if not url or not token:
            raise SplunkHecError(
                "Splunk HEC URL and token must both be configured."
            )

        SplunkService.validate_service_url(url, "Splunk HEC")

        payload = {
            "time": timestamp.timestamp(),
            "host": host,
            "source": "infrasecure:journald",
            "sourcetype": "_json",
            "index": current_app.config.get(
                "SPLUNK_INDEX",
                "fyp_security",
            ),
            "event": event,
        }

        try:
            # Bandit cannot resolve the integer timeout loaded from config.
            response = requests.post(  # nosec B113
                url,
                headers={"Authorization": f"Splunk {token}"},
                json=payload,
                timeout=current_app.config.get(
                    "SPLUNK_HEC_TIMEOUT",
                    10,
                ),
                verify=SplunkService._get_tls_verify_setting(),
            )
            response.raise_for_status()
            result = response.json()
        except requests.RequestException as error:
            raise SplunkHecError(
                "Splunk HEC did not accept the event."
            ) from error
        except ValueError as error:
            raise SplunkHecError(
                "Splunk HEC returned an invalid acknowledgement."
            ) from error

        if not isinstance(result, dict) or result.get("code") != 0:
            raise SplunkHecError(
                "Splunk HEC did not acknowledge the event."
            )

        return {"status": "acknowledged"}
