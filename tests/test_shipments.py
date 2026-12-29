"""Offline shipment regressions with a real HA sensor platform and fake transport."""

from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, Mock

from custom_components.australia_post.api import AusPostApiClient
from custom_components.australia_post.const import DOMAIN
from custom_components.australia_post.exceptions import ApiError
from custom_components.australia_post.models import AusPostData, Shipment
from custom_components.australia_post.sensor import async_setup_entry


def page(start, count, total=None):
    payload = {"shipments": [{"shipment_id": str(i)} for i in range(start, start + count)]}
    if total is not None:
        payload["pagination"] = {"total_number_of_records": total}
    return payload


class ShipmentTests(IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = AusPostApiClient(Mock(), Mock())
        self.request = self.client._async_request = AsyncMock()

    async def test_server_page_limit(self):
        self.request.side_effect = [page(0, 2, 3), page(2, 1, 3)]
        shipments = await self.client.async_get_all_active_shipments()
        self.assertEqual([s.shipment_id for s in shipments], ["0", "1", "2"])
        offsets = [c.kwargs["params"]["offset"] for c in self.request.await_args_list]
        self.assertEqual(offsets, ["0", "2"])

    async def test_exact_page_does_not_poll_again(self):
        self.request.side_effect = [page(0, 50, 50), page(50, 0, 50)]
        self.assertEqual(len(await self.client.async_get_all_active_shipments()), 50)
        self.request.assert_awaited_once()

    async def test_missing_total_uses_short_page(self):
        self.request.side_effect = [page(0, 50), page(50, 2)]
        self.assertEqual(len(await self.client.async_get_all_active_shipments()), 52)

    async def test_repeated_page_fails_instead_of_counting_duplicates(self):
        self.request.side_effect = [page(0, 50), page(0, 50), page(100, 0)]
        with self.assertRaises(ApiError):
            await self.client.async_get_all_active_shipments()
        self.assertEqual(self.request.await_count, 2)

    async def test_early_empty_page_does_not_publish_partial_counts(self):
        self.request.side_effect = [page(0, 50, 51), page(50, 0, 51)]
        with self.assertRaises(ApiError):
            await self.client.async_get_all_active_shipments()

    async def test_missing_id_rejects_incomplete_shipment(self):
        self.request.return_value = {"shipments": [{}]}
        with self.assertRaises(ApiError):
            await self.client.async_get_all_active_shipments()

    async def test_empty_active_list_is_valid(self):
        self.request.return_value = page(0, 0, 0)
        self.assertEqual(await self.client.async_get_all_active_shipments(), [])

    async def test_sensor_setup_counts_status_variants(self):
        statuses = ["Delivered", "DELIVERED", "CANNOT_BE_DELIVERED", "IN_TRANSIT"]
        shipments = [
            Shipment.from_dict({"shipment_id": str(i), "shipment_summary": {"status": status}})
            for i, status in enumerate(statuses)
        ]
        entry = SimpleNamespace(entry_id="fixture", data={}, async_on_unload=Mock())
        coordinator = SimpleNamespace(
            config_entry=entry,
            data=AusPostData([], shipments, {}),
            async_add_listener=Mock(),
            last_update_success=True,
        )
        hass = SimpleNamespace(data={DOMAIN: {entry.entry_id: coordinator}})
        entities = []
        await async_setup_entry(hass, entry, entities.extend)
        self.assertEqual(entities[0].native_value, 1)
        self.assertEqual(entities[1].native_value, 2)
        self.assertEqual(entities[-1].native_value, "IN_TRANSIT")
