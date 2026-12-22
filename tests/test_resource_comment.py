import asyncio

import httpx

from cyberbackup_mcp import server

RESOURCES = {"items": [
    {"id": "vm-1", "name": "VM1", "type": "resource.virtual_machine.vmwesx", "comment": ""},
    {"id": "vm-2", "name": "VM2", "type": "resource.virtual_machine.vmwesx", "comment": "КБ: Kirov Weekly"},
    {"id": "grp", "name": "All machines", "type": "resource.group.computers", "comment": "All machines"},
]}


def fake_api(monkeypatch):
    calls = []

    async def fake_get(site, path, params=None):
        return RESOURCES

    async def fake_request(site, method, path, params=None, json_body=None):
        calls.append((method, path, json_body))
        return httpx.Response(204)

    monkeypatch.setattr(server, "_get", fake_get)
    monkeypatch.setattr(server, "_request", fake_request)
    return calls


def test_writes_only_changed_known_resources(monkeypatch):
    calls = fake_api(monkeypatch)
    out = asyncio.run(server.set_resource_comment("kirov", {
        "vm-1": "Не в КБ: шаблон ВМ", "vm-2": "КБ: Kirov Weekly", "missing": "x"}))
    assert calls == [("PUT", "/api/resource_manager/v1/epm/resources/vm-1/comment",
                      {"comment": "Не в КБ: шаблон ВМ"})]
    assert "VM1: ok (was '')" in out
    assert "VM2: unchanged" in out
    assert "missing: not found, skipped" in out


def test_list_resources_shows_meaningful_comments_only(monkeypatch):
    fake_api(monkeypatch)
    out = asyncio.run(server.list_resources("kirov", type_filter=""))
    assert "VM2  type=resource.virtual_machine.vmwesx  id=vm-2  comment='КБ: Kirov Weekly'" in out
    assert "All machines  type=resource.group.computers  id=grp\n" in out + "\n"
