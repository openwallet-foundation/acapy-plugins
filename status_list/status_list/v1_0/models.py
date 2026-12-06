"""Status List Models."""

import random
import string
from typing import List, Optional

from acapy_agent.messaging.models.base_record import BaseRecord, BaseRecordSchema
from acapy_agent.messaging.valid import Uri
from acapy_agent.wallet.util import b64_to_bytes, bytes_to_b64
from bitarray import bitarray
from bitarray import util as bitutil
from marshmallow import fields
from marshmallow.validate import OneOf, Regexp

from .config import Config, DEFAULT_LIST_SIZE, DEFAULT_SHARD_SIZE  # noqa: F401
from .error import DuplicateListNumberError
from .feistel import FeistelPermutation


ISSUER_ID_VALIDATOR = Regexp(rf"{Uri.PATTERN}\Z", error="Value {input} is not URI")
SD_JWT_VC_ISSUER = "sd_jwt_vc_issuer"
MDOC_REVOCATION_LIST_SIGNER = "mdoc_revocation_list_signer"
CERTIFICATE_PURPOSES = (SD_JWT_VC_ISSUER, MDOC_REVOCATION_LIST_SIGNER)


class StatusListDef(BaseRecord):
    """Status List Definition."""

    RECORD_TOPIC = "status-list"
    RECORD_TYPE = "status-list-def"
    RECORD_ID_NAME = "id"
    TAG_NAMES = {"supported_cred_id", "status_purpose"}

    class Meta:
        """Status List Definition Metadata."""

        schema_class = "StatusListDefSchema"

    def __init__(
        self,
        *,
        id: Optional[str] = None,
        supported_cred_id: Optional[str] = None,
        status_purpose: Optional[str] = None,
        status_message: Optional[list] = None,
        status_size: Optional[int] = -1,
        shard_size: Optional[int] = -1,
        list_type: Optional[str] = None,
        token_format: Optional[str] = None,
        list_size: Optional[int] = -1,
        list_seed: Optional[str] = None,
        list_index: Optional[int] = -1,
        list_number: Optional[str] = None,
        next_list_number: Optional[str] = None,
        list_numbers: Optional[List[str]] = None,
        issuer_did: Optional[str] = None,
        verification_method: Optional[str] = None,
        signing_multikey: Optional[str] = None,
        issuer_id: Optional[str] = None,
        certificate_purpose: Optional[str] = None,
        **kwargs,
    ) -> None:
        """Initialize a new status list definition instance."""

        super().__init__(id, **kwargs)

        self.supported_cred_id = supported_cred_id
        self.status_purpose = status_purpose
        self.status_message = status_message
        self.status_size = status_size
        self.shard_size = shard_size
        self.list_type = list_type
        self.token_format = token_format
        self.list_size = list_size
        self.list_seed = list_seed
        self.list_index = list_index
        self.list_number = list_number
        self.next_list_number = next_list_number
        self.list_numbers = list_numbers
        self.issuer_did = issuer_did
        self.verification_method = verification_method
        self.signing_multikey = signing_multikey
        self.issuer_id = issuer_id
        self.certificate_purpose = certificate_purpose

        if not self.list_seed:
            self.seed_list()
        if not self.status_purpose:
            self.status_purpose = "revocation"
        if not self.token_format:
            self.token_format = "jwt"
        if self.status_message is None:
            self.status_message = []
        if self.status_size is None or self.status_size <= 0:
            self.status_size = 1
        if self.shard_size is None or self.shard_size <= 0:
            self.shard_size = DEFAULT_SHARD_SIZE
        if self.list_size is None or self.list_size <= 0:
            self.list_size = DEFAULT_LIST_SIZE
        if self.list_index is None or self.list_index < 0:
            self.list_index = 0
        if self.list_numbers is None:
            self.list_numbers = []

    @property
    def id(self) -> str:
        """Accessor for the ID associated with this record."""
        return self._id

    @property
    def record_value(self) -> dict:
        """Return dict representation of the record for storage."""
        value = {
            prop: getattr(self, prop)
            for prop in (
                "status_purpose",
                "status_message",
                "status_size",
                "shard_size",
                "list_type",
                "token_format",
                "list_size",
                "list_seed",
                "list_index",
                "list_number",
                "next_list_number",
                "list_numbers",
                "issuer_did",
                "verification_method",
            )
        }
        # Stored only when set: older plugin versions reject unknown keys on load.
        for prop in ("signing_multikey", "issuer_id"):
            if getattr(self, prop):
                value[prop] = getattr(self, prop)
        if self.certificate_purpose is not None:
            value["certificate_purpose"] = self.certificate_purpose
        return value

    def get_random_entry(self) -> tuple:
        """Return a random entry from the status list."""
        # generate a random index
        master_key_bytes = self.list_seed.encode("utf-8")
        feistel = FeistelPermutation(self.list_size, master_key_bytes)
        random_index = feistel.permute(self.list_index)
        # calculate shard_number and shard_index
        shard_number = random_index // self.shard_size
        shard_index = random_index % self.shard_size
        return random_index, shard_number, shard_index

    def seed_list(self) -> str:
        """Seed the status list."""
        self.list_seed = "".join(
            random.choices(string.ascii_letters + string.digits, k=32)
        )

    def add_list_number(self, list_number: str) -> None:
        """Add a list number to the list of list numbers."""
        if list_number in self.list_numbers:
            raise DuplicateListNumberError("List number already exists")
        else:
            self.list_numbers.append(list_number)


class StatusListDefSchema(BaseRecordSchema):
    """Status List Definition Schema."""

    class Meta:
        """Status list definition schema metadata."""

        model_class = "StatusListDef"

    id = fields.Str(
        required=False,
        metadata={"description": "Status list definition identifier"},
    )

    supported_cred_id = fields.Str(
        required=False,
        metadata={"description": "Supported credential identifier"},
    )
    status_purpose = fields.Str(
        required=False,
        default="revocation",
        metadata={
            "description": (
                "Status purpose: 'refresh', 'revocation', 'suspension' or 'message'"
            ),
            "example": "revocation",
        },
    )
    status_message = fields.List(
        fields.Dict(),
        required=False,
        default=None,
        metadata={
            "description": "Status List message status",
            "example": [
                {"status": "0x00", "message": "active"},
                {"status": "0x01", "message": "revoked"},
                {"status": "0x10", "message": "pending"},
                {"status": "0x11", "message": "suspended"},
            ],
        },
    )
    status_size = fields.Int(
        required=False,
        default=1,
        metadata={"description": "Status size in bits", "example": 1},
    )
    shard_size = fields.Int(
        required=False,
        metadata={
            "description": "Number of entries in each shard, between 1 and list_size",
            "example": 1024,
        },
    )
    list_type = fields.Str(
        required=False,
        metadata={
            "description": "Status list type: 'w3c', 'ietf' or none",
            "example": "ietf",
        },
    )
    token_format = fields.Str(
        required=False,
        metadata={
            "description": "Status list token format: 'jwt', or 'cwt' for IETF lists",
            "example": "jwt",
        },
    )
    list_size = fields.Int(
        required=False,
        metadata={
            "description": (
                "Number of entries in the list, must be power of two, minimum 131072"
            ),
            "example": 131072,
        },
    )
    list_seed = fields.Str(
        required=False,
        metadata={
            "description": "Current status list random seed",
            "example": "abc123",
        },
    )
    list_index = fields.Int(
        required=False,
        metadata={"description": "Current status list index", "example": 10240},
    )
    list_number = fields.Str(
        required=False,
        metadata={"description": "Next status list number", "example": 11},
    )
    next_list_number = fields.Str(
        required=False,
        metadata={"description": "Next status list number", "example": 11},
    )
    list_numbers = fields.List(
        fields.Str(),
        required=False,
        metadata={"description": "Status list numbers", "example": [1, 2, 3]},
    )
    issuer_did = fields.Str(
        required=False,
        metadata={
            "description": "Issuer DID for the status list",
            "example": "did:web:example.com",
        },
    )
    verification_method = fields.Str(
        required=False,
        metadata={
            "description": "Issuer DID for the status list",
            "example": (
                "did:web:example.com#z6Mkgg342Ycpuk263R9d8Aq6MUaxPn1DDeHyGo38EefXmgDL"
            ),
        },
    )
    signing_multikey = fields.Str(
        required=False,
        metadata={
            "description": (
                "Multikey of the wallet key that signs the status list. "
                "Takes priority over issuer_did and verification_method."
            ),
            "example": "zDnaeZv4cPZ9zVfMvxWdjnXc1hFXY9LYM894FyZpVsGHnx3oG",
        },
    )
    certificate_purpose = fields.Str(
        required=False,
        allow_none=True,
        validate=OneOf(CERTIFICATE_PURPOSES),
        metadata={"description": "Certificate purpose for signing_multikey"},
    )
    issuer_id = fields.Str(
        required=False,
        validate=ISSUER_ID_VALIDATOR,
        metadata={
            "description": "Issuer identifier for signing_multikey",
            "example": "https://issuer.example.com",
        },
    )


class StatusListShard(BaseRecord):
    """Status List Shard."""

    RECORD_TOPIC = "status-list"
    RECORD_TYPE = "status-list-shard"
    RECORD_ID_NAME = "id"
    TAG_NAMES = {"definition_id", "list_number", "shard_number"}

    class Meta:
        """Status List Shard Metadata."""

        schema_class = "StatusListShardSchema"

    def __init__(
        self,
        *,
        id: Optional[str] = None,
        definition_id: str = None,
        list_number: Optional[str] = None,
        shard_number: Optional[str] = None,
        shard_size: int,
        status_size: int,
        status_encoded: Optional[str] = None,
        mask_encoded: Optional[str] = None,
        **kwargs,
    ) -> None:
        """Initialize a new status list shard instance."""

        super().__init__(id, **kwargs)

        self.definition_id = definition_id
        self.list_number = list_number
        self.shard_number = shard_number
        self.shard_size = shard_size
        self.status_size = status_size
        self.status_encoded = status_encoded
        self.mask_encoded = mask_encoded

        if self.status_encoded is None:
            self.status_bits = bitutil.zeros(self.shard_size * self.status_size)

        if self.mask_encoded is None:
            self.mask_bits = bitutil.ones(self.shard_size)

    @property
    def id(self) -> str:
        """Accessor for the ID associated with this record."""
        return self._id

    @property
    def record_value(self) -> dict:
        """Return dict representation of the record for storage."""
        return {
            prop: getattr(self, prop)
            for prop in (
                "definition_id",
                "list_number",
                "shard_number",
                "shard_size",
                "status_size",
                "status_encoded",
                "mask_encoded",
            )
        }

    @property
    def status_bits(self) -> bitarray:
        """Parse encoded status string to bits."""
        status_bytes = b64_to_bytes(self.status_encoded, True)
        status_bits = bitarray()
        status_bits.frombytes(status_bytes)
        while len(status_bits) > self.shard_size * self.status_size:
            for i in range(self.status_size):
                status_bits.pop(len(status_bits) - 1)
        return status_bits

    @status_bits.setter
    def status_bits(self, bits: bitarray):
        """Encode status bits to a string."""
        self.status_encoded = bytes_to_b64(bits.tobytes(), True)

    @property
    def mask_bits(self) -> bitarray:
        """Parse encoded mask string to bits."""
        mask_bytes = b64_to_bytes(self.mask_encoded, True)
        mask_bits = bitarray()
        mask_bits.frombytes(mask_bytes)
        while len(mask_bits) > self.shard_size:
            mask_bits.pop(len(mask_bits) - 1)
        return mask_bits

    @mask_bits.setter
    def mask_bits(self, bits: bitarray):
        """Encode mask bits to a string."""
        self.mask_encoded = bytes_to_b64(bits.tobytes(), True)


class StatusListShardSchema(BaseRecordSchema):
    """Status List Shard Schema."""

    class Meta:
        """Status List Shard Schema Metadata."""

        model_class = "StatusListShard"

    id = fields.Str(
        required=False,
        metadata={
            "description": "Status list shard identifier",
        },
    )

    definition_id = fields.Str(
        required=True,
        metadata={
            "description": "Status list definition identifier",
        },
    )
    list_number = fields.Str(
        required=True,
        metadata={
            "description": "Status list number",
            "example": "3",
        },
    )
    shard_number = fields.Str(
        required=True,
        metadata={
            "description": "Status list shard number",
            "example": "512",
        },
    )
    shard_size = fields.Int(
        required=True,
        metadata={
            "description": "Number of entries in each shard, between 1 and list_size",
            "example": 1024,
        },
    )
    status_size = fields.Int(
        required=False,
        default=1,
        metadata={"description": "Status size in bits", "example": 1},
    )
    status_encoded = fields.Str(
        required=False,
        metadata={
            "description": "Status list bitstring gzipped.",
            "example": "H4sIAEHCVmcC_2NgAAD_EtlBAgAAAA==",
        },
    )
    mask_encoded = fields.Str(
        required=False,
        metadata={
            "description": "Status list mask bitstring gzipped.",
            "example": "H4sIAEbCVmcC__sHAJYwB4gBAAAA",
        },
    )


class StatusListCred(BaseRecord):
    """Status List Credential."""

    RECORD_TOPIC = "status-list"
    RECORD_TYPE = "status-list-cred"
    RECORD_ID_NAME = "id"
    TAG_NAMES = {"definition_id", "credential_id"}

    class Meta:
        """Status List Credential Metadata."""

        schema_class = "StatusListCredSchema"

    def __init__(
        self,
        *,
        id: Optional[str] = None,
        definition_id: str = None,
        credential_id: str = None,
        list_number: Optional[str] = None,
        list_index: Optional[str] = None,
        **kwargs,
    ) -> None:
        """Initialize a new status list credential instance."""

        super().__init__(id, **kwargs)

        self.definition_id = definition_id
        self.credential_id = credential_id
        self.list_number = list_number
        self.list_index = list_index

    @property
    def id(self) -> str:
        """Accessor for the ID associated with this record."""
        return self._id

    @property
    def record_value(self) -> dict:
        """Return dict representation of the record for storage."""
        return {
            prop: getattr(self, prop)
            for prop in (
                "definition_id",
                "credential_id",
                "list_number",
                "list_index",
            )
        }


class StatusListCredSchema(BaseRecordSchema):
    """Status List Credential Schema."""

    class Meta:
        """Status List Credential Schema Metadata."""

        model_class = "StatusListCred"

    id = fields.Str(
        required=False,
        metadata={
            "description": "Status list credential identifier",
        },
    )

    definition_id = fields.Str(
        required=True,
        metadata={
            "description": "Status list definition identifier",
        },
    )
    credential_id = fields.Str(
        required=True,
        metadata={
            "description": "Status list credential identifier",
        },
    )
    list_number = fields.Str(
        required=True,
        metadata={
            "description": "Status list number",
            "example": "3",
        },
    )
    list_index = fields.Str(
        required=True,
        metadata={
            "description": "Status list index",
            "example": "512",
        },
    )


class StatusListReg(BaseRecord):
    """Status List Registry."""

    RECORD_TOPIC = "status-list"
    RECORD_TYPE = "status-list-reg"
    RECORD_ID_NAME = "id"

    class Meta:
        """Status List Registry Metadata."""

        schema_class = "StatusListRegSchema"

    def __init__(
        self,
        *,
        id: Optional[str] = None,
        list_count: Optional[int] = 0,
        **kwargs,
    ) -> None:
        """Initialize a new status list registry instance."""

        super().__init__(id, **kwargs)

        self.list_count = list_count

    @property
    def id(self) -> str:
        """Accessor for the ID associated with this record."""
        return self._id

    @property
    def record_value(self) -> dict:
        """Return dict representation of the record for storage."""
        return {prop: getattr(self, prop) for prop in ("list_count",)}


class StatusListRegSchema(BaseRecordSchema):
    """Status List Registry Schema."""

    class Meta:
        """Status List Registry Schema Metadata."""

        model_class = "StatusListReg"

    id = fields.Str(
        required=False,
        metadata={
            "description": "Status list registry identifier, same as the wallet id",
        },
    )

    list_count = fields.Int(
        required=True,
        metadata={
            "description": "Number of status lists created in the wallet",
        },
    )
