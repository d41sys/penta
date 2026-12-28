# The fixture's job runner: it loads a job from disk and runs its command. Never run.
import pickle
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/jobs/run", methods=["POST"])
def run_job():
    job = pickle.loads(request.data)
    output = subprocess.check_output(job["command"], shell=True)
    return output
