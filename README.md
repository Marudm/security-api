# 🔐 Security API - Dockerized Flask Service with CI/CD

## Descripción

Security API es un proyecto desarrollado en Python con Flask y Docker para demostrar buenas prácticas de desarrollo, automatización y despliegue continuo aplicadas a un entorno orientado a la ciberseguridad.

El proyecto implementa una API ligera con un endpoint de verificación de estado (`/health`), preparada para ejecutarse en contenedores Docker y validada automáticamente mediante GitHub Actions en cada cambio realizado en el repositorio.

## Tecnologías utilizadas

* Python 3.11
* Flask
* Docker
* Docker Compose
* Git & GitHub
* GitHub Actions (CI/CD)
* Pytest

## Características

* API desarrollada con Flask.
* Contenerización mediante Docker.
* Orquestación con Docker Compose.
* Pipeline de Integración Continua (CI) con GitHub Actions.
* Ejecución automática de pruebas.
* Construcción automática de la imagen Docker.
* Validación del endpoint `/health` para verificar la disponibilidad del servicio.

## Objetivo

Este proyecto forma parte de mi portfolio personal para reforzar conocimientos en automatización, contenedores y prácticas DevOps aplicadas a entornos de desarrollo y seguridad informática, con foco en la construcción de servicios confiables y fácilmente desplegables.
