"""Flask application package and application factory."""

from flask import Flask

from config import Config


def create_app(test_config=None):
    """Create and configure a Flask application instance."""
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    from app.database import init_app, init_db
    from app.api import api_bp
    from app.routes import bp

    init_app(app)
    app.register_blueprint(bp)
    app.register_blueprint(api_bp)
    with app.app_context():
        init_db()

    return app
