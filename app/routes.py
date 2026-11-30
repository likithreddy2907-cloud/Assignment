"""Web routes for the dashboard."""

from flask import Blueprint, render_template

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    """Render the browser dashboard; data is loaded from the JSON API."""
    return render_template("dashboard.html")
