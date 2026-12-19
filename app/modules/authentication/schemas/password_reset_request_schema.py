from pydantic import BaseModel, Field


class PasswordResetRequestSchema(BaseModel):
    token: str
    new_password: str = Field(min_length=8)
    confirm_password: str
