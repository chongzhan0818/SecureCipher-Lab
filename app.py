from flask import Flask, jsonify, render_template, request

from securecipher_lab import run_operation


def create_app() -> Flask:
    app = Flask(__name__)

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.post("/api/run")
    def api_run():
        payload = request.get_json(silent=True)
        if payload is None:
            return jsonify(
                {
                    "status": 1,
                    "message": "request body must be valid JSON",
                    "category": "",
                    "algorithm": "",
                    "action": "",
                    "result": None,
                }
            ), 400

        if not isinstance(payload, dict):
            return jsonify(
                {
                    "status": 1,
                    "message": "request JSON must be an object",
                    "category": "",
                    "algorithm": "",
                    "action": "",
                    "result": None,
                }
            ), 400

        response = run_operation(payload)
        status_code = 200 if response["status"] == 0 else 400
        return jsonify(response), status_code

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
