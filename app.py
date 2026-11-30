from flask import (
    Flask, request, redirect, session,
    render_template_string, flash, url_for, abort
)
import sqlite3
import os
import secrets
from datetime import date, datetime
from contextlib import contextmanager
from functools import wraps
from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY", "cambia-esta-clave-en-produccion"
)

DB = "saludconnect.db"


# =====================================
# BASE DE DATOS
# =====================================

@contextmanager
def conexion():
    con = sqlite3.connect(DB)
    con.execute("PRAGMA foreign_keys = ON")
    con.row_factory = sqlite3.Row

    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def inicializar_db():
    with conexion() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS pacientes(
            documento TEXT PRIMARY KEY,
            nombre TEXT NOT NULL,
            correo TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS examenes(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            documento TEXT NOT NULL,
            nombre TEXT NOT NULL,
            fecha TEXT NOT NULL,
            resultado TEXT,
            estado TEXT NOT NULL,
            FOREIGN KEY(documento)
                REFERENCES pacientes(documento)
        );

        CREATE TABLE IF NOT EXISTS citas(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            documento TEXT NOT NULL,
            especialidad TEXT NOT NULL,
            medico TEXT NOT NULL,
            fecha TEXT NOT NULL,
            hora TEXT NOT NULL,
            estado TEXT NOT NULL DEFAULT 'Activa',
            FOREIGN KEY(documento)
                REFERENCES pacientes(documento)
        );

        CREATE UNIQUE INDEX IF NOT EXISTS
        horario_medico_unico
        ON citas(medico, fecha, hora)
        WHERE estado = 'Activa';
        """)


# =====================================
# CLASE PACIENTE
# =====================================

class Paciente:

    def __init__(self, documento, nombre="", correo="", password=""):
        self.documento = documento
        self.nombre = nombre
        self.correo = correo
        self.password = password

    def registrar(self):
        with conexion() as con:
            con.execute("""
                INSERT INTO pacientes
                (documento, nombre, correo, password)
                VALUES (?, ?, ?, ?)
            """, (
                self.documento,
                self.nombre,
                self.correo,
                generate_password_hash(self.password)
            ))

    def consultar_examenes(self):
        with conexion() as con:
            return con.execute("""
                SELECT * FROM examenes
                WHERE documento=?
                ORDER BY fecha DESC
            """, (self.documento,)).fetchall()

    def consultar_citas(self):
        with conexion() as con:
            return con.execute("""
                SELECT * FROM citas
                WHERE documento=?
                ORDER BY fecha DESC, hora DESC
            """, (self.documento,)).fetchall()

    def agendar_cita(self, especialidad, medico, fecha, hora):
        cita = CitaMedica(
            self.documento,
            especialidad,
            medico,
            fecha,
            hora
        )
        return cita.guardar()


# =====================================
# CLASE EXAMEN MEDICO
# =====================================

class ExamenMedico:

    def __init__(self, documento, nombre, fecha, resultado, estado):
        self.documento = documento
        self.nombre = nombre
        self.fecha = fecha
        self.resultado = resultado
        self.estado = estado

    def guardar(self):
        with conexion() as con:
            con.execute("""
                INSERT INTO examenes
                (documento, nombre, fecha, resultado, estado)
                VALUES (?, ?, ?, ?, ?)
            """, (
                self.documento,
                self.nombre,
                self.fecha,
                self.resultado,
                self.estado
            ))

    def consultar_resultado(self):
        return self.resultado


# =====================================
# CLASE MEDICO
# =====================================

MEDICOS = {
    "Dr. Carlos Gómez": "Medicina general",
    "Dra. Laura Martínez": "Odontología"
}


class Medico:

    def __init__(self, nombre, especialidad, registro=""):
        self.nombre = nombre
        self.especialidad = especialidad
        self.registro = registro

    def consultar_agenda(self):
        with conexion() as con:
            return con.execute("""
                SELECT fecha, hora
                FROM citas
                WHERE medico=? AND estado='Activa'
                ORDER BY fecha, hora
            """, (self.nombre,)).fetchall()

    def verificar_disponibilidad(self, fecha, hora):
        with conexion() as con:
            ocupado = con.execute("""
                SELECT id FROM citas
                WHERE medico=?
                AND fecha=?
                AND hora=?
                AND estado='Activa'
            """, (self.nombre, fecha, hora)).fetchone()

        return ocupado is None


# =====================================
# CLASE CITA MEDICA
# =====================================

class CitaMedica:

    def __init__(self, documento, especialidad, medico, fecha, hora):
        self.documento = documento
        self.especialidad = especialidad
        self.medico = medico
        self.fecha = fecha
        self.hora = hora

    def guardar(self):

        try:
            fecha_obj = datetime.strptime(
                self.fecha, "%Y-%m-%d"
            ).date()

            hora_obj = datetime.strptime(
                self.hora, "%H:%M"
            )

        except (ValueError, TypeError):
            return False

        if fecha_obj < date.today():
            return False

        if fecha_obj == date.today():
            if hora_obj.strftime("%H:%M") <= datetime.now().strftime("%H:%M"):
                return False

        if self.medico not in MEDICOS:
            return False

        if MEDICOS[self.medico] != self.especialidad:
            return False

        try:
            # BEGIN IMMEDIATE evita reservas simultáneas
            # del mismo horario.
            with conexion() as con:
                con.execute("BEGIN IMMEDIATE")

                con.execute("""
                    INSERT INTO citas
                    (documento, especialidad, medico,
                     fecha, hora, estado)
                    VALUES (?, ?, ?, ?, ?, 'Activa')
                """, (
                    self.documento,
                    self.especialidad,
                    self.medico,
                    self.fecha,
                    self.hora
                ))

            return True

        except sqlite3.IntegrityError:
            return False


# =====================================
# PROTECCION CSRF
# =====================================

def obtener_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)

    return session["_csrf_token"]


@app.context_processor
def incluir_token():
    return {"csrf_token": obtener_token}


@app.before_request
def proteger_formularios():
    if request.method == "POST":
        token = session.get("_csrf_token", "")
        enviado = request.form.get("_csrf_token", "")

        if not token or not secrets.compare_digest(token, enviado):
            abort(400, description="Token de seguridad inválido.")


# =====================================
# DECORADOR DE LOGIN
# =====================================

def login_requerido(funcion):

    @wraps(funcion)
    def verificar(*args, **kwargs):

        if not session.get("documento"):
            flash("Debes iniciar sesión primero.")
            return redirect(url_for("inicio"))

        return funcion(*args, **kwargs)

    return verificar


# =====================================
# DISEÑO GENERAL
# =====================================

HTML = """
<!DOCTYPE html>
<html lang="es">

<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>SaludConnect</title>

<style>

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    font-family: Arial, sans-serif;
    background: #f1f6fa;
    color: #243b53;
}

header {
    background: #087eaa;
    color: white;
    padding: 20px 6%;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
}

header h2 {
    color: white;
    margin: 0;
}

nav {
    display: flex;
    flex-wrap: wrap;
    gap: 18px;
}

nav a {
    color: white;
    text-decoration: none;
    font-weight: bold;
}

nav a:hover {
    text-decoration: underline;
}

main {
    max-width: 1050px;
    margin: 35px auto;
    padding: 15px;
    min-height: 70vh;
}

.card {
    background: white;
    padding: 28px;
    border-radius: 14px;
    margin-bottom: 22px;
    box-shadow: 0 3px 15px #dce5ed;
}

h1, h2 {
    color: #164e70;
}

input, select {
    width: 100%;
    padding: 13px;
    margin: 8px 0 18px;
    border: 1px solid #ccd8e2;
    border-radius: 8px;
}

button, .boton {
    display: inline-block;
    background: #087eaa;
    color: white;
    border: none;
    padding: 12px 20px;
    border-radius: 8px;
    cursor: pointer;
    text-decoration: none;
    font-size: 14px;
}

button:hover, .boton:hover {
    background: #075b7b;
}

table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 20px;
}

td, th {
    text-align: left;
    padding: 13px;
    border-bottom: 1px solid #ddd;
}

th {
    background: #eaf4f9;
}

.mensaje {
    background: #e1f5e9;
    padding: 13px;
    border-radius: 8px;
    margin-bottom: 15px;
}

.error {
    background: #ffe6e6;
    padding: 13px;
    border-radius: 8px;
}

.grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 18px;
}

.estadistica {
    background: #eaf6fb;
    padding: 22px;
    border-radius: 12px;
}

.estadistica h2 {
    font-size: 32px;
    margin: 8px 0;
}

footer {
    text-align: center;
    padding: 25px;
    color: #718398;
}

a {
    color: #087eaa;
}

@media(max-width: 650px) {
    header {
        gap: 18px;
    }

    nav {
        gap: 12px;
    }

    .card {
        padding: 18px;
        overflow-x: auto;
    }

    table {
        min-width: 650px;
    }
}

</style>
</head>

<body>

<header>

    <h2>♥ SaludConnect</h2>

    <nav>
    {% if usuario %}
        <a href="{{ url_for('panel') }}">Inicio</a>
        <a href="{{ url_for('examenes') }}">Exámenes</a>
        <a href="{{ url_for('citas') }}">Citas</a>
        <a href="{{ url_for('salir') }}">Cerrar sesión</a>
    {% else %}
        <a href="{{ url_for('inicio') }}">Ingresar</a>
        <a href="{{ url_for('registro') }}">Registrarse</a>
    {% endif %}
    </nav>

</header>

<main>

{% with mensajes = get_flashed_messages() %}
    {% for mensaje in mensajes %}
        <p class="mensaje">{{ mensaje }}</p>
    {% endfor %}
{% endwith %}

{{ contenido }}

</main>

<footer>
    SaludConnect © 2026
    <br>
    Tu salud, conectada contigo.
</footer>

</body>
</html>
"""


def pagina(plantilla, **datos):
    contenido = render_template_string(plantilla, **datos)

    return render_template_string(
        HTML,
        contenido=Markup(contenido),
        usuario=session.get("documento")
    )


# =====================================
# REGISTRO DE PACIENTES
# =====================================

@app.route("/registro", methods=["GET", "POST"])
def registro():

    if session.get("documento"):
        return redirect(url_for("panel"))

    if request.method == "POST":

        documento = request.form.get("documento", "").strip()
        nombre = request.form.get("nombre", "").strip()
        correo = request.form.get("correo", "").strip().lower()
        password = request.form.get("password", "")
        confirmar = request.form.get("confirmar", "")

        if not all([documento, nombre, correo, password]):
            flash("Completa todos los campos.")
            return redirect(url_for("registro"))

        if len(documento) > 30 or len(nombre) > 100:
            flash("Documento o nombre demasiado largo.")
            return redirect(url_for("registro"))

        if len(password) < 8:
            flash("La contraseña debe tener mínimo 8 caracteres.")
            return redirect(url_for("registro"))

        if password != confirmar:
            flash("Las contraseñas no coinciden.")
            return redirect(url_for("registro"))

        if "@" not in correo:
            flash("Introduce un correo válido.")
            return redirect(url_for("registro"))

        try:
            paciente = Paciente(
                documento,
                nombre,
                correo,
                password
            )

            paciente.registrar()

            flash("¡Cuenta creada correctamente! Ahora inicia sesión.")
            return redirect(url_for("inicio"))

        except sqlite3.IntegrityError:
            flash("El documento o correo ya está registrado.")
            return redirect(url_for("registro"))

    return pagina("""
    <div class="card">

        <h1>Crear cuenta</h1>
        <p>Únete a SaludConnect y gestiona tus servicios médicos.</p>

        <form method="POST">

            <input type="hidden" name="_csrf_token"
                   value="{{ csrf_token() }}">

            <label>Documento de identidad</label>
            <input name="documento" maxlength="30"
                   placeholder="Número de documento" required>

            <label>Nombre completo</label>
            <input name="nombre" maxlength="100"
                   placeholder="Tu nombre completo" required>

            <label>Correo electrónico</label>
            <input type="email" name="correo"
                   placeholder="correo@ejemplo.com" required>

            <label>Contraseña</label>
            <input type="password" name="password"
                   minlength="8" required>

            <label>Confirmar contraseña</label>
            <input type="password" name="confirmar"
                   minlength="8" required>

            <button type="submit">Crear mi cuenta</button>

        </form>

        <p>¿Ya tienes una cuenta?
        <a href="{{ url_for('inicio') }}">Inicia sesión</a></p>

    </div>
    """)


# =====================================
# INICIO DE SESION
# =====================================

@app.route("/", methods=["GET", "POST"])
def inicio():

    if session.get("documento"):
        return redirect(url_for("panel"))

    if request.method == "POST":

        documento = request.form.get("documento", "").strip()
        password = request.form.get("password", "")

        with conexion() as con:
            paciente = con.execute("""
                SELECT * FROM pacientes
                WHERE documento=?
            """, (documento,)).fetchone()

        if paciente and check_password_hash(
            paciente["password"], password
        ):

            session.clear()
            session["documento"] = paciente["documento"]
            session["nombre"] = paciente["nombre"]

            return redirect(url_for("panel"))

        flash("Documento o contraseña incorrectos.")

    return pagina("""
    <div class="card">

        <h1>Bienvenido a SaludConnect</h1>

        <p>Tu salud, conectada contigo.</p>

        <h2>Iniciar sesión</h2>

        <form method="POST">

            <input type="hidden" name="_csrf_token"
                   value="{{ csrf_token() }}">

            <label>Documento:</label>
            <input name="documento" required>

            <label>Contraseña:</label>
            <input type="password" name="password" required>

            <button type="submit">Ingresar</button>

        </form>

        <p>¿No tienes cuenta?
        <a href="{{ url_for('registro') }}">Regístrate aquí</a></p>

    </div>
    """)


# =====================================
# PANEL PRINCIPAL
# =====================================

@app.route("/panel")
@login_requerido
def panel():

    documento = session["documento"]

    with conexion() as con:

        examenes = con.execute("""
            SELECT COUNT(*) AS total
            FROM examenes
            WHERE documento=?
        """, (documento,)).fetchone()["total"]

        citas = con.execute("""
            SELECT COUNT(*) AS total
            FROM citas
            WHERE documento=?
            AND estado='Activa'
        """, (documento,)).fetchone()["total"]

    return pagina("""
    <div class="card">

        <h1>Hola, {{ nombre }}</h1>

        <p>Bienvenido a tu portal médico SaludConnect.</p>

        <div class="grid">

            <div class="estadistica">
                <p>Exámenes registrados</p>
                <h2>{{ examenes }}</h2>
            </div>

            <div class="estadistica">
                <p>Citas activas</p>
                <h2>{{ citas }}</h2>
            </div>

        </div>

        <br>

        <h2>Mis servicios</h2>

        <p>
        Consulta tus resultados médicos y revisa tus citas.
        </p>

        <a class="boton" href="{{ url_for('examenes') }}">
            Consultar exámenes
        </a>

        <a class="boton" href="{{ url_for('citas') }}">
            Agendar una cita
        </a>

    </div>
    """,
    nombre=session["nombre"],
    examenes=examenes,
    citas=citas
    )


# =====================================
# EXAMENES MEDICOS
# =====================================

@app.route("/examenes")
@login_requerido
def examenes():

    paciente = Paciente(session["documento"])
    datos = paciente.consultar_examenes()

    return pagina("""
    <div class="card">

        <h1>Mis exámenes médicos</h1>

        {% if datos %}

        <table>

            <tr>
                <th>Examen</th>
                <th>Fecha</th>
                <th>Resultado</th>
                <th>Estado</th>
            </tr>

            {% for e in datos %}
            <tr>
                <td>{{ e["nombre"] }}</td>
                <td>{{ e["fecha"] }}</td>
                <td>{{ e["resultado"] or "Sin resultado" }}</td>
                <td>{{ e["estado"] }}</td>
            </tr>
            {% endfor %}

        </table>

        {% else %}

        <p>Aún no tienes exámenes registrados.</p>

        {% endif %}

    </div>
    """, datos=datos)


# =====================================
# AGENDAR Y CONSULTAR CITAS
# =====================================

@app.route("/citas", methods=["GET", "POST"])
@login_requerido
def citas():

    if request.method == "POST":

        especialidad = request.form.get("especialidad", "")
        medico = request.form.get("medico", "")
        fecha = request.form.get("fecha", "")
        hora = request.form.get("hora", "")

        if MEDICOS.get(medico) != especialidad:

            flash("Selecciona una especialidad y un médico válidos.")

        else:

            paciente = Paciente(session["documento"])

            resultado = paciente.agendar_cita(
                especialidad,
                medico,
                fecha,
                hora
            )

            if resultado:
                flash("¡Tu cita fue agendada correctamente!")
            else:
                flash(
                    "No fue posible agendar. Verifica la fecha, "
                    "la hora y la disponibilidad."
                )

        return redirect(url_for("citas"))

    paciente = Paciente(session["documento"])
    datos = paciente.consultar_citas()

    return pagina("""
    <div class="card">

        <h1>Agendar cita médica</h1>

        <p>Selecciona el servicio médico que necesitas.</p>

        <form method="POST">

            <input type="hidden" name="_csrf_token"
                   value="{{ csrf_token() }}">

            <label>Especialidad:</label>

            <select name="especialidad" required>
                <option value="">Seleccionar especialidad</option>
                <option value="Medicina general">
                    Medicina general
                </option>
                <option value="Odontología">
                    Odontología
                </option>
            </select>

            <label>Médico:</label>

            <select name="medico" required>
                <option value="">Seleccionar médico</option>
                <option value="Dr. Carlos Gómez">
                    Dr. Carlos Gómez
                </option>
                <option value="Dra. Laura Martínez">
                    Dra. Laura Martínez
                </option>
            </select>

            <label>Fecha:</label>

            <input
                type="date"
                name="fecha"
                min="{{ hoy }}"
                required
            >

            <label>Hora:</label>

            <input
                type="time"
                name="hora"
                min="07:00"
                max="18:00"
                required
            >

            <button type="submit">Agendar cita</button>

        </form>

    </div>

    <div class="card">

        <h2>Mis citas médicas</h2>

        {% if datos %}

        <table>

            <tr>
                <th>Especialidad</th>
                <th>Médico</th>
                <th>Fecha</th>
                <th>Hora</th>
                <th>Estado</th>
                <th>Acción</th>
            </tr>

            {% for c in datos %}

            <tr>

                <td>{{ c["especialidad"] }}</td>
                <td>{{ c["medico"] }}</td>
                <td>{{ c["fecha"] }}</td>
                <td>{{ c["hora"] }}</td>
                <td>{{ c["estado"] }}</td>

                <td>

                    {% if c["estado"] == "Activa" %}

                    <form method="POST"
                          action="{{ url_for('cancelar', id=c['id']) }}">

                        <input type="hidden"
                               name="_csrf_token"
                               value="{{ csrf_token() }}">

                        <button type="submit">
                            Cancelar
                        </button>

                    </form>

                    {% else %}

                    No disponible

                    {% endif %}

                </td>

            </tr>

            {% endfor %}

        </table>

        {% else %}

        <p>Aún no tienes citas agendadas.</p>

        {% endif %}

    </div>
    """,
    datos=datos,
    hoy=date.today().isoformat()
    )


# =====================================
# CANCELAR CITAS
# =====================================

@app.route("/cancelar/<int:id>", methods=["POST"])
@login_requerido
def cancelar(id):

    with conexion() as con:

        resultado = con.execute("""
            UPDATE citas
            SET estado='Cancelada'
            WHERE id=?
            AND documento=?
            AND estado='Activa'
        """, (id, session["documento"]))

    if resultado.rowcount:
        flash("La cita fue cancelada correctamente.")
    else:
        flash("No se encontró una cita activa para cancelar.")

    return redirect(url_for("citas"))


# =====================================
# CERRAR SESION
# =====================================

@app.route("/salir")
def salir():

    session.clear()

    flash("Has cerrado sesión correctamente.")

    return redirect(url_for("inicio"))


# =====================================
# PAGINA NO ENCONTRADA
# =====================================

@app.errorhandler(404)
def no_encontrado(error):

    return pagina("""
    <div class="card">
        <h1>Página no encontrada</h1>
        <p>La página que buscas no existe.</p>
        <a class="boton" href="{{ url_for('inicio') }}">
            Volver al inicio
        </a>
    </div>
    """), 404


# =====================================
# INICIAR SALUDCONNECT
# =====================================

if __name__ == "__main__":

    inicializar_db()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
