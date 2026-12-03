# Owner: Person 2 (Backend)

from flask import Flask, render_template

app = Flask(__name__)


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/keys")
def keys():
    return render_template("keys.html")


@app.get("/drop/<drop_id>")
def receive_drop(drop_id: str):
    return render_template("receive.html", drop_id=drop_id)


@app.post("/api/keys/generate")
def generate_keys():
    return {"error": "Not implemented yet"}, 501


@app.post("/api/drop")
def create_drop():
    return {"error": "Not implemented yet"}, 501


@app.get("/api/drop/<drop_id>/info")
def drop_info(drop_id: str):
    return {"error": "Not implemented yet"}, 501


@app.post("/api/drop/<drop_id>/unlock")
def unlock_drop(drop_id: str):
    return {"error": "Not implemented yet"}, 501


@app.post("/api/benchmark")
def benchmark():
    return {"error": "Not implemented yet"}, 501


if __name__ == "__main__":
    app.run()
