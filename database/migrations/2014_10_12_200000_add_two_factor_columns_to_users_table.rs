use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.after("password", |table| {
                table.text("two_factor_secret").nullable();
                table.text("two_factor_recovery_codes").nullable();
                table.timestamp("two_factor_confirmed_at").nullable();
            });
        })
        .await
}
