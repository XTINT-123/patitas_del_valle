from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from .models import Perfil

CAMPOS_REGISTRO = ("username", "first_name", "last_name", "email", "telefono", "direccion", "barrio")


def validar_registro(datos, password, password2):
    """Devuelve una lista con los mensajes de error (vacía si todo está bien)."""
    errores = []

    if not datos["username"]:
        errores.append("El nombre de usuario es obligatorio.")
    elif len(datos["username"]) > 150:
        errores.append("El nombre de usuario no puede superar los 150 caracteres.")
    elif User.objects.filter(username__iexact=datos["username"]).exists():
        errores.append("Ese nombre de usuario ya está en uso.")

    if not datos["first_name"]:
        errores.append("El nombre es obligatorio.")

    correo = datos["email"]
    if "@" not in correo or "." not in correo.split("@")[-1]:
        errores.append("El correo electrónico no es válido.")
    elif User.objects.filter(email__iexact=correo).exists():
        errores.append("Ese correo electrónico ya está registrado.")

    if not password:
        errores.append("Debe ingresar una contraseña.")
    elif password != password2:
        errores.append("Las contraseñas no coinciden.")
    else:
        try:
            validate_password(password)
        except ValidationError as exc:
            errores.extend(exc.messages)

    return errores


def registro_view(request):
    datos = {campo: "" for campo in CAMPOS_REGISTRO}
    errores = []

    if request.method == "POST":
        for campo in CAMPOS_REGISTRO:
            datos[campo] = request.POST.get(campo, "").strip()
        password = request.POST.get("password", "")
        password2 = request.POST.get("password2", "")

        errores = validar_registro(datos, password, password2)
        if not errores:
            usuario = User.objects.create_user(
                username=datos["username"],
                first_name=datos["first_name"],
                last_name=datos["last_name"],
                email=datos["email"],
                password=password,
            )
            Perfil.objects.create(
                usuario=usuario,
                telefono=datos["telefono"],
                direccion=datos["direccion"],
                barrio=datos["barrio"],
            )
            login(request, usuario)
            messages.success(request, f"¡Bienvenido a Patitas del Valle, {usuario.first_name}!")
            return redirect("inicio")

    return render(request, "usuarios/registro.html", {"datos": datos, "errores": errores})


def login_view(request):
    username = ""
    errores = []

    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        usuario = authenticate(request, username=username, password=password)
        if usuario is not None:
            login(request, usuario)
            messages.success(request, f"Sesión iniciada como {usuario.username}.")
            siguiente = request.POST.get("next") or request.GET.get("next") or ""
            if siguiente and url_has_allowed_host_and_scheme(siguiente, allowed_hosts={request.get_host()}):
                return redirect(siguiente)
            return redirect("inicio")
        errores.append("Usuario o contraseña incorrectos.")

    return render(request, "usuarios/login.html", {"username": username, "errores": errores})


@require_POST
def logout_view(request):
    logout(request)
    messages.info(request, "Has cerrado sesión.")
    return redirect("inicio")
