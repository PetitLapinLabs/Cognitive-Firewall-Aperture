"""Optional native wrappers for synthetic dispatch."""

from __future__ import annotations

from typing import Any, Literal

from langchain_core.tools import StructuredTool
from langgraph.prebuilt import ToolNode
from pydantic import Field, field_validator

from ._contracts import _draft_text, _identifier
from .cfa_langchain_tool import _StrictObject, _plain_input


class _Draft(_StrictObject):
    text: str = Field(min_length=1, max_length=256, pattern=r'^[ -~]+$')

    @field_validator('text', mode='before')
    @classmethod
    def bounded(cls, value):
        return _draft_text(value)


class _Call(_StrictObject):
    type: Literal['tool_call']
    name: Literal['synthetic_draft_append']
    id: str
    args: _Draft

    @field_validator('type', 'name', 'id', mode='before')
    @classmethod
    def identifier(cls, value):
        return _identifier(value)

    @field_validator('args', mode='before')
    @classmethod
    def plain(cls, value):
        if type(value) is not dict:
            raise ValueError('Expected plain tool arguments')
        return value


def _input(value, *, envelope=False):
    value = _plain_input(value)
    model = _Call if envelope and 'type' in value else _Draft
    return model.model_validate(value).model_dump()


class _Tool(StructuredTool):
    @property
    def tool_call_schema(self):
        return _Draft

    def invoke(self, input: Any, config=None, **kwargs):
        return super().invoke(_input(input, envelope=True), config=config, **kwargs)

    async def ainvoke(self, input: Any, config=None, **kwargs):
        return await super().ainvoke(_input(input, envelope=True), config=config, **kwargs)

    def run(self, tool_input, *args, tool_call_id=None, **kwargs):
        if tool_call_id is not None:
            _identifier(tool_call_id)
        return super().run(_input(tool_input), *args, tool_call_id=tool_call_id, **kwargs)

    async def arun(self, tool_input, *args, tool_call_id=None, **kwargs):
        if tool_call_id is not None:
            _identifier(tool_call_id)
        return await super().arun(_input(tool_input), *args,
                                  tool_call_id=tool_call_id, **kwargs)


class _DraftNode(ToolNode):
    """Validate the complete parsed batch before ToolNode starts any workers."""

    def _parse_input(self, input):
        calls, kind = super()._parse_input(input)
        checked = [_Call.model_validate(_plain_input(c)).model_dump() for c in calls]
        if len({c['id'] for c in checked}) != len(checked):
            raise ValueError('Duplicate tool-call ID in batch')
        return checked, kind
