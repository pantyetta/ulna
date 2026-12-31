//! The statements for `ulna_devices`.

use sqlx::{FromRow, Row, postgres::PgRow};
use ulna_auth::VlanId;

use super::{
    super::{PostgreSql, span},
    created, number,
};
use crate::admin::{DeviceEntry, IfPresent, Put};

const LIST_DEVICES: &str = "SELECT mac, vlan FROM ulna_devices WHERE mac > $1 \
     AND strpos(replace(mac, ':', ''), $3) > 0 ORDER BY mac LIMIT $2";

const GET_DEVICE: &str = "SELECT mac, vlan FROM ulna_devices WHERE mac = $1";

const CREATE_DEVICE: &str = concat!(
    "INSERT INTO ulna_devices (mac, vlan) VALUES ($1, $2) \
     ON CONFLICT (mac) DO NOTHING RETURNING mac, vlan",
    created!()
);

const PUT_DEVICE: &str = concat!(
    "INSERT INTO ulna_devices (mac, vlan) VALUES ($1, $2) \
     ON CONFLICT (mac) DO UPDATE SET vlan = excluded.vlan RETURNING mac, vlan",
    created!()
);

const DELETE_DEVICE: &str = "DELETE FROM ulna_devices WHERE mac = $1";

impl FromRow<'_, PgRow> for DeviceEntry {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            mac: row.try_get("mac")?,
            vlan: row.try_get("vlan")?,
        })
    }
}

impl PostgreSql {
    pub async fn list_devices(
        &self,
        search: &str,
        after: &str,
        limit: i64,
    ) -> Result<Vec<DeviceEntry>, sqlx::Error> {
        self.list(
            span("SELECT", "ulna_devices"),
            LIST_DEVICES,
            search,
            after,
            limit,
        )
        .await
    }

    pub async fn get_device(&self, mac: &str) -> Result<Option<DeviceEntry>, sqlx::Error> {
        self.one(
            span("SELECT", "ulna_devices"),
            sqlx::query(GET_DEVICE).bind(mac.to_owned()),
        )
        .await
    }

    pub async fn put_device(
        &self,
        mac: &str,
        vlan: Option<VlanId>,
        if_present: IfPresent,
    ) -> Result<Put<DeviceEntry>, sqlx::Error> {
        let statement = sqlx::query(match if_present {
            IfPresent::Replace => PUT_DEVICE,
            IfPresent::Keep => CREATE_DEVICE,
        });
        self.put(
            span("INSERT", "ulna_devices"),
            statement.bind(mac.to_owned()).bind(number(vlan)),
        )
        .await
    }

    pub async fn delete_device(&self, mac: &str) -> Result<bool, sqlx::Error> {
        self.delete(span("DELETE", "ulna_devices"), DELETE_DEVICE, mac)
            .await
    }
}
