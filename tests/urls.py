from django.http import HttpResponse, JsonResponse
from django.urls import path

from ipregistry_django.decorators import allow_countries, block_countries, block_threats


def country_view(request):
    info = request.ipregistry
    code = info.location.country.code if info and info.location and info.location.country else None
    return JsonResponse({"country": code})


async def async_country_view(request):
    from ipregistry_django import aget_ipregistry

    info = await aget_ipregistry(request)
    code = info.location.country.code if info and info.location and info.location.country else None
    return JsonResponse({"country": code})


@allow_countries("DE", "FR")
def eu_only_view(request):
    return HttpResponse("ok")


@block_countries("KP", "SY")
def geoblocked_view(request):
    return HttpResponse("ok")


@block_threats("proxy", "vpn")
def guarded_view(request):
    return HttpResponse("ok")


@block_threats()
async def async_guarded_view(request):
    return HttpResponse("ok")


def permission_denied_view(request, exception):
    return HttpResponse("custom-403", status=403)


handler403 = permission_denied_view


def plain_view(request):
    return HttpResponse("ok")


def template_view(request):
    from django.shortcuts import render

    return render(request, "country.html")


urlpatterns = [
    path("", plain_view),
    path("async-country/", async_country_view),
    path("async-guarded/", async_guarded_view),
    path("country/", country_view),
    path("eu-only/", eu_only_view),
    path("geoblocked/", geoblocked_view),
    path("guarded/", guarded_view),
    path("static/asset.css", plain_view),
    path("template/", template_view),
]
