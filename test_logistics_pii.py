from app.schema.data_profiler import profile_database
from collections import Counter
import os
from dotenv import load_dotenv

load_dotenv()


DATABASE_URL = os.getenv("LOGISTICS_READONLY_DATABASE_URL")

result = profile_database(
    database_url=DATABASE_URL,
    sample_rows=100
)

for table_name, table in result["tables"].items():
    for column_name, column in table["columns"].items():
        if column.get("pii_category"):
            print(
                table_name,
                column_name,
                column["pii_category"],
                column.get("pii_detection_method"),
                column.get("pii_confidence"),
                column.get("sample_values")
            )