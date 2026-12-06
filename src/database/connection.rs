#[cfg(any(feature = "db-sqlite", feature = "db-mysql"))]
use crate::database::error::DatabaseError;
#[cfg(feature = "db-mysql")]
use sqlx::MySqlPool;
#[cfg(feature = "db-sqlite")]
use sqlx::SqlitePool;

#[derive(Clone)]
pub enum DatabaseConnection {
    #[cfg(feature = "db-sqlite")]
    Sqlite(SqlitePool),
    #[cfg(feature = "db-mysql")]
    MySql(MySqlPool),
}

impl DatabaseConnection {
    #[cfg(feature = "db-sqlite")]
    pub async fn connect_sqlite(url: &str) -> Result<Self, DatabaseError> {
        let pool = SqlitePool::connect(url).await?;
        Ok(DatabaseConnection::Sqlite(pool))
    }

    #[cfg(feature = "db-mysql")]
    pub async fn connect_mysql(url: &str) -> Result<Self, DatabaseError> {
        let pool = MySqlPool::connect(url).await?;
        Ok(DatabaseConnection::MySql(pool))
    }

    #[cfg(feature = "db-mysql")]
    pub async fn connect_mariadb(url: &str) -> Result<Self, DatabaseError> {
        Self::connect_mysql(url).await
    }
}
