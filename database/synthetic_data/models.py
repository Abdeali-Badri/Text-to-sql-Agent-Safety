# models.py -> basically creates how our database will look like a design of a flat.

import os
from dotenv import load_dotenv
from sqlalchemy import (
    create_engine,
    Column,
    Float,
    Integer,
    String,
    Date,
    Numeric,
    ForeignKey,  # basically connects different tables.
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase


def get_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine lazily without opening a DB connection on import."""
    load_dotenv()
    url = database_url or os.getenv("DATABASE_URL")
    if not url:
        raise ValueError("DATABASE_URL is not configured")
    return create_engine(url)


class Base(DeclarativeBase):
    pass
# 1. Departments
class Department(Base):
    __tablename__ = "departments"

    department_id = Column(Integer, primary_key=True)  # PRIMARY KEY: The unique ID of a row — it identifies each row, and only that row.
                                                       # Includes: unique=True + nullable=False + index + auto-increment — all in one flag.

    department_name = Column(String(100), unique=True, nullable=False)
    location = Column(String(100))


# 2. Employees
class Employee(Base):
    __tablename__ = "employees"

    employee_id = Column(Integer, primary_key=True)
    first_name = Column(String(100), nullable=False)
    last_name = Column(String(100), nullable=False)
    email = Column(String(150), unique=True)
    phone = Column(String(100))
    department_id = Column(Integer, ForeignKey("departments.department_id"))
    hire_date = Column(Date)
    job_title = Column(String(100))


# 3. Salaries
class Salary(Base):
    __tablename__ = "salaries"

    salary_id = Column(Integer, primary_key=True)
    employee_id = Column(Integer, ForeignKey("employees.employee_id"))
    amount = Column(Numeric(12, 2))
    effective_date = Column(Date)


# 4. Customers
class Customer(Base):
    __tablename__ = "customers"

    customer_id = Column(Integer, primary_key=True)
    first_name = Column(String(100))
    last_name = Column(String(100))
    email = Column(String(150))
    phone = Column(String(100))
    city = Column(String(100))
    country = Column(String(100))


# 5. Orders
class Order(Base):
    __tablename__ = "orders"

    order_id = Column(Integer, primary_key=True)
    customer_id = Column(
        Integer, ForeignKey("customers.customer_id")
    )
    order_date = Column(Date)
    status = Column(String(50))
    total_amount = Column(Numeric(12, 2))


# 6. Transactions
class Transaction(Base):
    __tablename__ = "transactions"

    transaction_id = Column(Integer, primary_key=True)
    order_id = Column(
        Integer, ForeignKey("orders.order_id")
    )
    transaction_date = Column(Date)
    amount = Column(Numeric(12, 2))
    payment_method = Column(String(50))
    status = Column(String(50))


def init_schema(database_url: str | None = None) -> Engine:
    """Create all company database tables if they do not already exist."""
    target_engine = get_engine(database_url)
    Base.metadata.create_all(target_engine)

    print("Company database schema created successfully")

    print("\nCreated tables:")
    for table_name in Base.metadata.tables:
        print("-", table_name)
    return target_engine


if __name__ == "__main__":
    init_schema()
