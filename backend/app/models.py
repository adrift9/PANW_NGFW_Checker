from typing import Any, Literal

from pydantic import BaseModel, Field


DeviceKind = Literal["firewall", "panorama"]
LocationKind = Literal["local", "shared", "device-group"]
RulebaseKind = Literal["rulebase", "pre-rulebase", "post-rulebase"]
ChangeAction = Literal["create", "update", "delete"]
ObjectKind = Literal[
    "address",
    "address-group",
    "service",
    "service-group",
    "security-rule",
    "nat-rule",
]


class DeviceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=80)
    kind: DeviceKind = "firewall"


class DeviceOut(BaseModel):
    id: int
    name: str
    host: str
    port: int
    username: str
    kind: DeviceKind
    created_at: str


class ConnectRequest(BaseModel):
    password: str = Field(min_length=1)
    device_id: int | None = None
    host: str | None = None
    port: int = 22
    username: str | None = None
    kind: DeviceKind | None = None


class InventoryQuery(BaseModel):
    vsys: str | None = None
    location: LocationKind = "local"
    device_group: str | None = None
    rulebase: RulebaseKind = "rulebase"


class ChangeContext(BaseModel):
    device_kind: DeviceKind = "firewall"
    vsys: str | None = None
    multi_vsys: bool = False
    location: LocationKind = "local"
    device_group: str | None = None
    rulebase: RulebaseKind = "rulebase"


class ChangeRequest(BaseModel):
    action: ChangeAction
    object_kind: ObjectKind
    name: str = Field(min_length=1, max_length=63)
    context: ChangeContext
    payload: dict[str, Any] = Field(default_factory=dict)


class ConfirmRequest(BaseModel):
    confirm: bool = False
    device_group: str | None = None


class LoginRequest(BaseModel):
    password: str = ""


class InventoryContext(BaseModel):
    vsys: str | None = None
    location: LocationKind = "local"
    device_group: str | None = None
    rulebase: RulebaseKind = "rulebase"
    template: str | None = None


class InventoryEditRequest(InventoryContext):
    kind: Literal["zone", "interface", "address", "address-group", "service", "service-group"]
    name: str = Field(min_length=1, max_length=63)
    new_name: str | None = Field(default=None, max_length=63)
    value: str | None = Field(default=None, max_length=255)
    members: list[str] | None = None
    interfaces: list[str] | None = None


class InventorySelectionRequest(InventoryContext):
    ids: list[str] | None = None
    section: str | None = None
    selected: bool = True


class InventoryDraftDiscardRequest(InventoryContext):
    pass
