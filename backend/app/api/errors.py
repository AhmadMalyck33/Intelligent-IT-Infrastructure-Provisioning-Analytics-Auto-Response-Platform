from flask import jsonify


def api_error(code, message, status_code):
    return jsonify({
        "error": code,
        "message": message,
    }), status_code
