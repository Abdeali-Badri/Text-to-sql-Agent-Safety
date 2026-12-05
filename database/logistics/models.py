"""SQLAlchemy schema definition for the independent M4 Logistics PostgreSQL database.

This module does not open any database connections on import and contains zero
application-level Text-to-SQL or benchmark coupling.
"""

from __future__ import annotations

import os
from datetime import date, datetime
from decimal import Decimal

from dotenv import load_dotenv
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def get_logistics_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine lazily for the logistics database."""

    load_dotenv()
    url = database_url or os.getenv("LOGISTICS_DATABASE_URL")
    if not url:
        raise ValueError(
            "LOGISTICS_DATABASE_URL is not configured; pass database_url explicitly."
        )
    return create_engine(url)


class LogisticsBase(DeclarativeBase):
    """Declarative base shared exclusively by the 12 logistics tables."""


class Warehouse(LogisticsBase):
    __tablename__ = "warehouses"

    warehouse_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    warehouse_code: Mapped[str] = mapped_column(String(20), unique=True, nullable=False)
    warehouse_name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    facility_type: Mapped[str] = mapped_column(String(30), nullable=False)
    city: Mapped[str] = mapped_column(String(100), nullable=False)
    state_region: Mapped[str] = mapped_column(String(100), nullable=False)
    country_code: Mapped[str] = mapped_column(String(2), nullable=False)
    capacity_sqft: Mapped[int] = mapped_column(Integer, nullable=False)
    manager_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    opened_date: Mapped[date] = mapped_column(Date, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class Supplier(LogisticsBase):
    __tablename__ = "suppliers"

    supplier_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    supplier_code: Mapped[str] = mapped_column(String(20), unique=True, nullable=False)
    supplier_name: Mapped[str] = mapped_column(String(150), nullable=False)
    country_code: Mapped[str] = mapped_column(String(2), nullable=False)
    contact_email: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    website: Mapped[str | None] = mapped_column(String(200), nullable=True)
    lead_time_days: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    reliability_score: Mapped[Decimal] = mapped_column(Numeric(4, 2), nullable=False)
    is_preferred: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class Product(LogisticsBase):
    __tablename__ = "products"
    __table_args__ = (
        CheckConstraint("unit_cost >= 0", name="ck_products_unit_cost_nonneg"),
        CheckConstraint("unit_price >= 0", name="ck_products_unit_price_nonneg"),
        CheckConstraint("weight_kg > 0", name="ck_products_weight_pos"),
    )

    product_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sku: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    # Intentionally non-unique: distinct SKUs/suppliers may share a catalog product name.
    product_name: Mapped[str] = mapped_column(String(150), nullable=False)
    category: Mapped[str] = mapped_column(String(60), nullable=False)
    primary_supplier_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("suppliers.supplier_id", ondelete="RESTRICT"), nullable=False
    )
    unit_cost: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    unit_price: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    weight_kg: Mapped[Decimal] = mapped_column(Numeric(10, 3), nullable=False)
    is_cold_chain: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    hazard_class: Mapped[str | None] = mapped_column(String(30), nullable=True)
    reorder_level: Mapped[int] = mapped_column(Integer, nullable=False)
    discontinued_date: Mapped[date | None] = mapped_column(Date, nullable=True)


class Customer(LogisticsBase):
    __tablename__ = "customers"

    customer_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_code: Mapped[str] = mapped_column(String(24), unique=True, nullable=False)
    company_name: Mapped[str] = mapped_column(String(160), nullable=False)
    segment: Mapped[str] = mapped_column(String(40), nullable=False)
    credit_tier: Mapped[str] = mapped_column(String(20), nullable=False)
    contact_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    phone: Mapped[str | None] = mapped_column(String(40), nullable=True)
    tax_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    shipping_city: Mapped[str] = mapped_column(String(100), nullable=False)
    shipping_region: Mapped[str] = mapped_column(String(100), nullable=False)
    country_code: Mapped[str] = mapped_column(String(2), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Vehicle(LogisticsBase):
    __tablename__ = "vehicles"
    __table_args__ = (
        CheckConstraint("max_payload_kg > 0", name="ck_vehicles_payload_pos"),
    )

    vehicle_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    plate_number: Mapped[str] = mapped_column(String(24), unique=True, nullable=False)
    vin: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    vehicle_type: Mapped[str] = mapped_column(String(40), nullable=False)
    home_warehouse_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("warehouses.warehouse_id", ondelete="RESTRICT"), nullable=True
    )
    max_payload_kg: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    in_service_date: Mapped[date] = mapped_column(Date, nullable=False)
    retired_date: Mapped[date | None] = mapped_column(Date, nullable=True)


class Driver(LogisticsBase):
    __tablename__ = "drivers"

    driver_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    employee_code: Mapped[str] = mapped_column(String(20), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    license_number: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    license_class: Mapped[str | None] = mapped_column(String(16), nullable=True)
    home_warehouse_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("warehouses.warehouse_id", ondelete="RESTRICT"), nullable=False
    )
    # Optional 1:1 primary vehicle assignment.
    primary_vehicle_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("vehicles.vehicle_id", ondelete="RESTRICT"),
        unique=True,
        nullable=True,
    )
    phone: Mapped[str | None] = mapped_column(String(40), nullable=True)
    hire_date: Mapped[date] = mapped_column(Date, nullable=False)
    termination_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    employment_status: Mapped[str] = mapped_column(String(30), nullable=False)


class PurchaseOrder(LogisticsBase):
    __tablename__ = "purchase_orders"
    __table_args__ = (
        CheckConstraint("ordered_qty > 0", name="ck_po_ordered_qty_pos"),
        CheckConstraint("unit_cost >= 0", name="ck_po_unit_cost_nonneg"),
        CheckConstraint("total_cost >= 0", name="ck_po_total_cost_nonneg"),
    )

    purchase_order_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    po_number: Mapped[str] = mapped_column(String(28), unique=True, nullable=False)
    supplier_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("suppliers.supplier_id", ondelete="RESTRICT"), nullable=False
    )
    warehouse_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("warehouses.warehouse_id", ondelete="RESTRICT"), nullable=False
    )
    product_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("products.product_id", ondelete="RESTRICT"), nullable=False
    )
    ordered_qty: Mapped[int] = mapped_column(Integer, nullable=False)
    unit_cost: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    total_cost: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)
    order_date: Mapped[date] = mapped_column(Date, nullable=False)
    expected_date: Mapped[date] = mapped_column(Date, nullable=False)
    received_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False)


class Shipment(LogisticsBase):
    __tablename__ = "shipments"
    __table_args__ = (
        CheckConstraint("freight_cost >= 0", name="ck_shipments_freight_nonneg"),
    )

    shipment_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tracking_number: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    customer_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("customers.customer_id", ondelete="RESTRICT"), nullable=False
    )
    origin_warehouse_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("warehouses.warehouse_id", ondelete="RESTRICT"), nullable=False
    )
    vehicle_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("vehicles.vehicle_id", ondelete="RESTRICT"), nullable=True
    )
    driver_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("drivers.driver_id", ondelete="RESTRICT"), nullable=True
    )
    service_level: Mapped[str] = mapped_column(String(30), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    order_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    dispatched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    promised_delivery_date: Mapped[date] = mapped_column(Date, nullable=False)
    actual_delivery_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    freight_cost: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    delivery_notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class ShipmentItem(LogisticsBase):
    __tablename__ = "shipment_items"
    __table_args__ = (
        UniqueConstraint(
            "shipment_id",
            "product_id",
            name="uq_shipment_items_shipment_product",
        ),
        CheckConstraint("quantity > 0", name="ck_shipment_items_qty_pos"),
        CheckConstraint("unit_price >= 0", name="ck_shipment_items_price_nonneg"),
    )

    shipment_item_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    shipment_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("shipments.shipment_id", ondelete="RESTRICT"), nullable=False
    )
    product_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("products.product_id", ondelete="RESTRICT"), nullable=False
    )
    quantity: Mapped[int] = mapped_column(Integer, nullable=False)
    unit_price: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    discount_pct: Mapped[Decimal | None] = mapped_column(Numeric(5, 2), nullable=True)
    line_total: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)


class DeliveryEvent(LogisticsBase):
    __tablename__ = "delivery_events"

    event_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    shipment_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("shipments.shipment_id", ondelete="RESTRICT"), nullable=False
    )
    facility_warehouse_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("warehouses.warehouse_id", ondelete="RESTRICT"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    location_city: Mapped[str] = mapped_column(String(100), nullable=False)
    carrier_scan_code: Mapped[str] = mapped_column(String(24), nullable=False)
    delay_reason: Mapped[str | None] = mapped_column(String(120), nullable=True)


class InventoryTransaction(LogisticsBase):
    __tablename__ = "inventory_transactions"
    __table_args__ = (
        CheckConstraint("unit_valuation >= 0", name="ck_inv_tx_unit_val_nonneg"),
    )

    inventory_tx_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    warehouse_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("warehouses.warehouse_id", ondelete="RESTRICT"), nullable=False
    )
    product_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("products.product_id", ondelete="RESTRICT"), nullable=False
    )
    purchase_order_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("purchase_orders.purchase_order_id", ondelete="RESTRICT"),
        nullable=True,
    )
    shipment_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("shipments.shipment_id", ondelete="RESTRICT"), nullable=True
    )
    tx_type: Mapped[str] = mapped_column(String(30), nullable=False)
    quantity_delta: Mapped[int] = mapped_column(Integer, nullable=False)
    unit_valuation: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    tx_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    reference_note: Mapped[str | None] = mapped_column(String(160), nullable=True)


class ReturnRecord(LogisticsBase):
    __tablename__ = "returns"
    __table_args__ = (
        CheckConstraint("return_qty > 0", name="ck_returns_qty_pos"),
        CheckConstraint("refund_amount >= 0", name="ck_returns_refund_nonneg"),
    )

    return_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rma_number: Mapped[str] = mapped_column(String(28), unique=True, nullable=False)
    shipment_item_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("shipment_items.shipment_item_id", ondelete="RESTRICT"),
        nullable=False,
    )
    customer_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("customers.customer_id", ondelete="RESTRICT"), nullable=False
    )
    warehouse_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("warehouses.warehouse_id", ondelete="RESTRICT"), nullable=False
    )
    return_qty: Mapped[int] = mapped_column(Integer, nullable=False)
    refund_amount: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    return_reason: Mapped[str] = mapped_column(String(50), nullable=False)
    disposition: Mapped[str] = mapped_column(String(40), nullable=False)
    requested_date: Mapped[date] = mapped_column(Date, nullable=False)
    restocked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    inspection_notes: Mapped[str | None] = mapped_column(Text, nullable=True)


def init_logistics_schema(database_url: str | None = None) -> Engine:
    """Create all 12 logistics tables idempotently without dropping existing data."""

    engine = get_logistics_engine(database_url)
    LogisticsBase.metadata.create_all(engine)
    return engine
