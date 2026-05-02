# routes.py
from flask import Blueprint, request, jsonify
from models import db, User, Opportunity
from utils import hash_password, check_password
from flask_jwt_extended import create_access_token, jwt_required, get_jwt_identity
from datetime import timedelta
import uuid
from datetime import datetime, timedelta

routes = Blueprint("routes", __name__)

# In-memory reset storage
reset_tokens = {}

# ---------------- AUTH ---------------- #

@routes.route("/signup", methods=["POST"])
def signup():
    data = request.json

    if not all(k in data for k in ["full_name", "email", "password", "confirm_password"]):
        return jsonify({"error": "All fields required"}), 400

    if data["password"] != data["confirm_password"]:
        return jsonify({"error": "Passwords do not match"}), 400

    if len(data["password"]) < 8:
        return jsonify({"error": "Password too short"}), 400

    if User.query.filter_by(email=data["email"]).first():
        return jsonify({"error": "User already exists"}), 400

    user = User(
        full_name=data["full_name"],
        email=data["email"],
        password=hash_password(data["password"])
    )

    db.session.add(user)
    db.session.commit()

    return jsonify({"message": "Signup successful"}), 201


@routes.route("/login", methods=["POST"])
def login():
    data = request.json

    user = User.query.filter_by(email=data["email"]).first()

    if not user or not check_password(user.password, data["password"]):
        return jsonify({"error": "Invalid email or password"}), 401

    remember = data.get("remember", False)

    expires = timedelta(days=7) if remember else timedelta(hours=2)

    token = create_access_token(identity=user.id, expires_delta=expires)

    return jsonify({"token": token})


@routes.route("/forgot-password", methods=["POST"])
def forgot_password():
    data = request.json
    email = data.get("email")

    user = User.query.filter_by(email=email).first()

    if user:
        token = str(uuid.uuid4())
        reset_tokens[token] = {
            "email": email,
            "expires": datetime.utcnow() + timedelta(hours=1)
        }
        print("RESET LINK:", f"/reset-password/{token}")

    return jsonify({"message": "If email exists, reset link sent"})


@routes.route("/reset-password/<token>", methods=["POST"])
def reset_password(token):
    data = request.json

    if token not in reset_tokens:
        return jsonify({"error": "Invalid or expired token"}), 400

    record = reset_tokens[token]

    if datetime.utcnow() > record["expires"]:
        return jsonify({"error": "Token expired"}), 400

    user = User.query.filter_by(email=record["email"]).first()

    user.password = hash_password(data["password"])
    db.session.commit()

    del reset_tokens[token]

    return jsonify({"message": "Password reset successful"})


# ---------------- OPPORTUNITIES ---------------- #

@routes.route("/opportunities", methods=["GET"])
@jwt_required()
def get_opportunities():
    user_id = get_jwt_identity()

    ops = Opportunity.query.filter_by(user_id=user_id).all()

    result = []
    for op in ops:
        result.append({
            "id": op.id,
            "name": op.name,
            "duration": op.duration,
            "start_date": op.start_date,
            "description": op.description,
            "skills": op.skills.split(","),
            "category": op.category,
            "future_opportunities": op.future_opportunities,
            "max_applicants": op.max_applicants
        })

    return jsonify(result)


@routes.route("/opportunities", methods=["POST"])
@jwt_required()
def create_opportunity():
    user_id = get_jwt_identity()
    data = request.json

    required = ["name","duration","start_date","description","skills","category","future_opportunities"]

    if not all(k in data and data[k] for k in required):
        return jsonify({"error": "All required fields must be filled"}), 400

    op = Opportunity(
        user_id=user_id,
        name=data["name"],
        duration=data["duration"],
        start_date=data["start_date"],
        description=data["description"],
        skills=",".join(data["skills"]) if isinstance(data["skills"], list) else data["skills"],
        category=data["category"],
        future_opportunities=data["future_opportunities"],
        max_applicants=data.get("max_applicants")
    )

    db.session.add(op)
    db.session.commit()

    return jsonify({"message": "Opportunity created"})


@routes.route("/opportunities/<int:id>", methods=["GET"])
@jwt_required()
def get_one(id):
    user_id = get_jwt_identity()

    op = Opportunity.query.filter_by(id=id, user_id=user_id).first()

    if not op:
        return jsonify({"error": "Not found"}), 404

    return jsonify({
        "id": op.id,
        "name": op.name,
        "duration": op.duration,
        "start_date": op.start_date,
        "description": op.description,
        "skills": op.skills.split(","),
        "category": op.category,
        "future_opportunities": op.future_opportunities,
        "max_applicants": op.max_applicants
    })


@routes.route("/opportunities/<int:id>", methods=["PUT"])
@jwt_required()
def update_opportunity(id):
    user_id = get_jwt_identity()
    data = request.json

    op = Opportunity.query.filter_by(id=id, user_id=user_id).first()

    if not op:
        return jsonify({"error": "Not found"}), 404

    for field in ["name","duration","start_date","description","skills","category","future_opportunities","max_applicants"]:
        if field in data:
            if field == "skills" and isinstance(data[field], list):
                setattr(op, field, ",".join(data[field]))
            else:
                setattr(op, field, data[field])

    db.session.commit()

    return jsonify({"message": "Updated"})


@routes.route("/opportunities/<int:id>", methods=["DELETE"])
@jwt_required()
def delete_opportunity(id):
    user_id = get_jwt_identity()

    op = Opportunity.query.filter_by(id=id, user_id=user_id).first()

    if not op:
        return jsonify({"error": "Not found"}), 404

    db.session.delete(op)
    db.session.commit()

    return jsonify({"message": "Deleted"})