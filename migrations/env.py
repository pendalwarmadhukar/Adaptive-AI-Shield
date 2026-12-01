from alembic import context
from storage import Base, engine
import gateway_models  # Register v2 gateway metadata for Alembic autogeneration.

with engine().connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()
