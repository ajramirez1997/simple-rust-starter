use anyhow::Result;
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{path::Path, time::Duration};

pub async fn connect(database_url: &str, max_connections: u32) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect(database_url)
        .await?;

    Ok(pool)
}

pub async fn migrate(pool: &PgPool, migrations_dir: &str) -> Result<()> {
    let migrator = sqlx::migrate::Migrator::new(Path::new(migrations_dir)).await?;
    migrator.run(pool).await?;
    Ok(())
}
