from pathlib import Path
from uuid import uuid4
from flask import Flask, flash, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from config import Config
from database.models import ApplicationSetting, FileOperation, db
from encryption import decrypt_file, encrypt_file


def create_app() -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)

    for folder in [
        Path(app.instance_path),
        app.config["UPLOAD_FOLDER"],
        app.config["ENCRYPTED_FOLDER"],
        app.config["DECRYPTED_FOLDER"],
    ]:
        folder.mkdir(parents=True, exist_ok=True)

    db.init_app(app)

    with app.app_context():
        db.create_all()
        if not ApplicationSetting.query.first():
            db.session.add(ApplicationSetting(theme="light"))
            db.session.commit()

    def safe_resolve(base_dir: Path, filename: str) -> Path:
        base_resolved = Path(base_dir).resolve()
        candidate = (base_resolved / Path(filename).name).resolve()
        if base_resolved not in candidate.parents:
            raise ValueError("Invalid file path.")
        return candidate

    @app.route("/")
    def index():
        total_encrypted = FileOperation.query.filter_by(
            operation_type="Encrypt", operation_status="Success"
        ).count()
        total_decrypted = FileOperation.query.filter_by(
            operation_type="Decrypt", operation_status="Success"
        ).count()
        recent_ops = FileOperation.query.order_by(FileOperation.id.desc()).limit(10).all()
        return render_template(
            "index.html",
            total_encrypted=total_encrypted,
            total_decrypted=total_decrypted,
            recent_ops=recent_ops,
        )

    @app.route("/encrypt", methods=["GET", "POST"])
    def encrypt_route():
        if request.method == "POST":
            uploaded = request.files.get("file")
            password = request.form.get("password", "")

            if not uploaded or not uploaded.filename:
                flash("Please choose a file to encrypt.", "error")
                return redirect(url_for("encrypt_route"))
            if not password:
                flash("Please enter an encryption password.", "error")
                return redirect(url_for("encrypt_route"))

            clean_name = secure_filename(uploaded.filename) or "uploaded_file"
            temp_input = safe_resolve(app.config["UPLOAD_FOLDER"], f"{uuid4().hex}_{clean_name}")
            enc_name = f"{clean_name}_{uuid4().hex[:8]}.enc"
            enc_output = safe_resolve(app.config["ENCRYPTED_FOLDER"], enc_name)

            try:
                uploaded.save(temp_input)
                out_size = encrypt_file(temp_input, enc_output, password)
                db.session.add(
                    FileOperation(
                        original_filename=clean_name,
                        encrypted_filename=enc_name,
                        operation_type="Encrypt",
                        algorithm="AES-256-GCM",
                        file_size=out_size,
                        operation_status="Success",
                    )
                )
                db.session.commit()
                flash(f"Encrypted '{clean_name}' successfully.", "success")
                return redirect(url_for("history"))
            except Exception as exc:
                enc_output.unlink(missing_ok=True)
                db.session.add(
                    FileOperation(
                        original_filename=clean_name,
                        encrypted_filename=None,
                        operation_type="Encrypt",
                        algorithm="AES-256-GCM",
                        file_size=0,
                        operation_status="Failed",
                    )
                )
                db.session.commit()
                flash(str(exc), "error")
                return redirect(url_for("encrypt_route"))
            finally:
                temp_input.unlink(missing_ok=True)

        return render_template("encrypt.html")

    @app.route("/decrypt", methods=["GET", "POST"])
    def decrypt_route():
        if request.method == "POST":
            uploaded = request.files.get("file")
            password = request.form.get("password", "")

            if not uploaded or not uploaded.filename:
                flash("Please choose an .enc file to decrypt.", "error")
                return redirect(url_for("decrypt_route"))
            if not password:
                flash("Please enter the decryption password.", "error")
                return redirect(url_for("decrypt_route"))

            clean_name = secure_filename(uploaded.filename) or "encrypted.enc"
            temp_enc = safe_resolve(app.config["UPLOAD_FOLDER"], f"{uuid4().hex}_{clean_name}")
            base_name = clean_name[:-4] if clean_name.endswith(".enc") else f"decrypted_{clean_name}"
            restored_name = f"{uuid4().hex[:8]}_{base_name}"
            dec_output = safe_resolve(app.config["DECRYPTED_FOLDER"], restored_name)

            try:
                uploaded.save(temp_enc)
                out_size = decrypt_file(temp_enc, dec_output, password)
                db.session.add(
                    FileOperation(
                        original_filename=restored_name,
                        encrypted_filename=clean_name,
                        operation_type="Decrypt",
                        algorithm="AES-256-GCM",
                        file_size=out_size,
                        operation_status="Success",
                    )
                )
                db.session.commit()
                flash("File decrypted and verified successfully.", "success")
                return redirect(url_for("history"))
            except Exception as exc:
                dec_output.unlink(missing_ok=True)
                db.session.add(
                    FileOperation(
                        original_filename=clean_name,
                        encrypted_filename=clean_name,
                        operation_type="Decrypt",
                        algorithm="AES-256-GCM",
                        file_size=0,
                        operation_status="Failed",
                    )
                )
                db.session.commit()
                flash(str(exc), "error")
                return redirect(url_for("decrypt_route"))
            finally:
                temp_enc.unlink(missing_ok=True)

        return render_template("decrypt.html")

    @app.route("/history")
    def history():
        operations = FileOperation.query.order_by(FileOperation.id.desc()).all()
        return render_template("history.html", operations=operations)

    @app.route("/download/<int:op_id>")
    def download_file(op_id: int):
        op = FileOperation.query.get_or_404(op_id)
        if op.operation_status != "Success":
            flash("No output file is available for a failed operation.", "error")
            return redirect(url_for("history"))

        if op.operation_type == "Encrypt" and op.encrypted_filename:
            target = safe_resolve(app.config["ENCRYPTED_FOLDER"], op.encrypted_filename)
            download_name = op.encrypted_filename
        elif op.operation_type == "Decrypt":
            target = safe_resolve(app.config["DECRYPTED_FOLDER"], op.original_filename)
            download_name = op.original_filename
        else:
            flash("File record is incomplete.", "error")
            return redirect(url_for("history"))

        if not target.is_file():
            flash("Output file no longer exists on disk.", "error")
            return redirect(url_for("history"))

        return send_file(target, as_attachment=True, download_name=download_name)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True)