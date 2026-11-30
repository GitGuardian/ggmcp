"""Public schema guarantees for the shared internal-incident filters."""

import typing

import pytest

from gg_api_core.tools.count_internal_incidents import CountIncidentsParams
from gg_api_core.tools.incident_filters import (
    INTEGRATION_TO_API,
    LOWERCASE_FILTERS,
    SECRET_MANAGER_TYPE_TO_API,
    SOURCE_TYPE_TO_API,
    IncidentFilters,
    Integration,
    SecretManagerType,
    SourceType,
)
from gg_api_core.tools.list_internal_incidents import ListIncidentsParams


def _list_filters():
    for name, field in IncidentFilters.model_fields.items():
        for arg in typing.get_args(field.annotation):
            if typing.get_origin(arg) is list:
                item_type = typing.get_args(arg)[0]
                if typing.get_origin(item_type) is typing.Literal:
                    value = typing.get_args(item_type)[0]
                else:
                    value = 1 if item_type is int or typing.get_args(item_type)[:1] == (int,) else "x"
                yield pytest.param(name, value, id=name)
                break


@pytest.mark.parametrize(("field", "value"), list(_list_filters()))
def test_every_list_filter_accepts_a_single_value(field, value):
    """
    GIVEN a single value for a list filter, as LLM callers often send
    WHEN the shared incident filters are validated
    THEN the value becomes a one-item list
    """
    assert getattr(IncidentFilters(**{field: value}), field) == [value]


CLOSED_VOCABULARY_FILTERS = (
    "source_type",
    "source_criticality",
    "presence",
    "public_exposure",
    "integration",
    "issue_tracker",
    "secret_manager_type",
)


@pytest.mark.parametrize(
    ("vocabulary", "translation"),
    [
        pytest.param(SourceType, SOURCE_TYPE_TO_API, id="source_type"),
        pytest.param(Integration, INTEGRATION_TO_API, id="integration"),
        pytest.param(SecretManagerType, SECRET_MANAGER_TYPE_TO_API, id="secret_manager_type"),
    ],
)
def test_every_translated_value_is_one_the_agent_can_send(vocabulary, translation):
    """
    GIVEN a table translating agent values to the endpoint's
    WHEN its keys are compared with the values the filter accepts
    THEN each key is an accepted value, and no endpoint name is offered next to the name that covers it
    """
    offered = set(typing.get_args(vocabulary))
    assert translation.keys() <= offered
    sent_under_another_name = {
        api_value for name, api_values in translation.items() for api_value in api_values if api_value != name
    }
    # sharepoint_online is offered next to the two source types it covers, as in the public API.
    assert sent_under_another_name & offered <= {"sharepoint_online_drive", "sharepoint_online_pages"}


@pytest.mark.parametrize("tool_params", [ListIncidentsParams, CountIncidentsParams])
@pytest.mark.parametrize("field", CLOSED_VOCABULARY_FILTERS)
def test_closed_vocabulary_filters_advertise_their_values(tool_params, field):
    """
    GIVEN a filter with a closed vocabulary
    WHEN the input schema of either internal incident tool is generated
    THEN the filter lists its values, and takes them in any case
    """
    (list_schema,) = [
        option for option in tool_params.model_json_schema()["properties"][field]["anyOf"] if "items" in option
    ]
    annotation = next(
        arg for arg in typing.get_args(IncidentFilters.model_fields[field].annotation) if typing.get_origin(arg) is list
    )
    assert list_schema["items"]["enum"] == list(typing.get_args(typing.get_args(annotation)[0]))
    assert field in LOWERCASE_FILTERS


def test_list_and_count_preserve_their_tool_specific_schemas():
    """
    GIVEN shared incident filter definitions
    WHEN the two public input schemas are generated
    THEN list keeps pagination and its three distinct field descriptions
    """
    list_schema = ListIncidentsParams.model_json_schema()
    count_schema = CountIncidentsParams.model_json_schema()
    list_fields = list_schema["properties"]
    count_fields = count_schema["properties"]
    assert list_schema["title"] == "ListIncidentsParams"
    assert count_schema["title"] == "CountIncidentsParams"
    assert list_fields.keys() - count_fields.keys() == {"per_page", "cursor", "get_all", "ordering"}
    assert list(list_fields)[:4] == ["per_page", "cursor", "get_all", "ordering"]
    assert not count_fields.keys() - list_fields.keys()

    descriptions = {
        "status": (
            "Filter by status: TRIGGERED (unassigned active), ASSIGNED (assigned active), RESOLVED, IGNORED. "
            "Default excludes IGNORED. Pass [] for no filter.",
            " Note that OPENED is not a valid status but means 'TRIGGERED OR ASSIGNED'.",
        ),
        "score_min": (
            "Filter incidents with a score greater than or equal to this value (0-100).",
            " Higher scores indicate higher priority incidents.",
        ),
    }
    for name, (common_description, list_suffix) in descriptions.items():
        assert count_fields[name]["description"] == common_description
        assert list_fields[name]["description"] == common_description + list_suffix
    assert count_fields["mine"]["description"] == (
        "If True, count only incidents assigned to the current user. Overrides assignee_id."
    )
    assert list_fields["mine"]["description"] == (
        "If True, fetch only incidents assigned to the current user. Overrides assignee_id."
    )
    for name, field in count_fields.items():
        if name not in {"status", "mine", "score_min"}:
            assert list_fields[name] == field
