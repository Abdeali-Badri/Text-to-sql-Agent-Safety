"""Deterministic synthetic data generator and edge-case verifier for m4_logistics_test."""

from __future__ import annotations

import argparse
import random
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

from faker import Faker
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from database.logistics.models import (
    Customer,
    DeliveryEvent,
    Driver,
    InventoryTransaction,
    LogisticsBase,
    Product,
    PurchaseOrder,
    ReturnRecord,
    Shipment,
    ShipmentItem,
    Supplier,
    Vehicle,
    Warehouse,
    get_logistics_engine,
    init_logistics_schema,
)

DEFAULT_SEED = 20261205
REFERENCE_DATE = date(2026, 12, 1)
REFERENCE_DT = datetime(2026, 12, 1, 18, 0, 0, tzinfo=timezone.utc)


def _money(value: float | Decimal) -> Decimal:
    return Decimal(str(value)).quantize(Decimal("0.01"))


def _weight(value: float | Decimal) -> Decimal:
    return Decimal(str(value)).quantize(Decimal("0.001"))


def _pct(value: float | Decimal) -> Decimal:
    return Decimal(str(value)).quantize(Decimal("0.01"))


def _build_warehouses() -> list[Warehouse]:
    specs = [
        ("WH-001", "Newark Atlantic Hub", "hub", "Newark", "NJ", "US", 145000, "Elena Vance", date(2019, 3, 15), True),
        ("WH-002", "Dallas Central Cross-Dock", "cross_dock", "Dallas", "TX", "US", 120000, "Marcus Reid", date(2020, 6, 1), True),
        ("WH-003", "Chicago Midwest Fulfillment", "fulfillment", "Chicago", "IL", "US", 85000, "Priya Nair", date(2021, 1, 12), True),
        ("WH-004", "Atlanta Southeast Fulfillment", "fulfillment", "Atlanta", "GA", "US", 85000, "David Brooks", date(2021, 4, 19), True),
        ("WH-005", "Los Angeles Pacific Cold Hub", "cold_storage", "Los Angeles", "CA", "US", 110000, "Hannah Sato", date(2020, 9, 10), True),
        ("WH-006", "Toronto Ontario Regional", "regional", "Toronto", "ON", "CA", 72000, "Liam Fraser", date(2022, 2, 8), True),
        ("WH-007", "Seattle Rainier Automated", "fulfillment", "Seattle", "WA", "US", 64000, None, date(2023, 5, 22), True),
        ("WH-008", "Memphis Air Cargo Depot", "hub", "Memphis", "TN", "US", 98000, "carlos Mendez", date(2022, 11, 3), True),
        # Low-activity regional depot
        ("WH-009", "Boise Micro Depot", "regional", "Boise", "ID", "US", 18000, "Grace Holloway", date(2025, 8, 1), True),
        # Empty / inactive reserve facility with 0 shipments, 0 POs, 0 inventory transactions
        ("WH-010", "Spokane Reserve Annex", "regional", "Spokane", "WA", "US", 24000, None, date(2026, 10, 15), False),
    ]
    return [
        Warehouse(
            warehouse_code=code,
            warehouse_name=name,
            facility_type=ftype,
            city=city,
            state_region=region,
            country_code=cc,
            capacity_sqft=cap,
            manager_name=mgr.title() if mgr else None,
            opened_date=opened,
            is_active=active,
        )
        for code, name, ftype, city, region, cc, cap, mgr, opened, active in specs
    ]


def _build_suppliers(fake: Faker, rng: random.Random) -> list[Supplier]:
    suppliers: list[Supplier] = []
    fixed_scores = [Decimal("98.50"), Decimal("98.50"), Decimal("96.00"), Decimal("96.00")]
    fixed_leads = [5, 5, 7, 7]
    for i in range(1, 19):
        code = f"SUP-{i:03d}"
        name = fake.company()
        cc = "CA" if i in (6, 15) else ("DE" if i in (10, 17) else "US")
        domain = f"supplier{i:03d}.logistics-example.com"
        score = (
            fixed_scores[i - 1]
            if i <= len(fixed_scores)
            else _money(rng.uniform(82.0, 99.5))
        )
        lead_days = fixed_leads[i - 1] if i <= len(fixed_leads) else rng.randint(3, 18)
        website = None if i in (4, 11, 18) else f"https://www.{domain}"
        suppliers.append(
            Supplier(
                supplier_code=code,
                supplier_name=name,
                country_code=cc,
                contact_email=f"orders@{domain}",
                website=website,
                lead_time_days=lead_days,
                reliability_score=score,
                is_preferred=(i <= 6),
            )
        )
    return suppliers


def _build_products(
    rng: random.Random, suppliers: list[Supplier]
) -> list[Product]:
    categories = [
        "Electronics",
        "Medical",
        "Apparel",
        "Food & Beverage",
        "Industrial",
        "Packaging",
    ]
    adjectives = [
        "Precision",
        "Modular",
        "Heavy-Duty",
        "Sterile",
        "Insulated",
        "Compact",
        "Industrial",
        "Reinforced",
        "Smart",
        "Cryo",
        "Anti-Static",
        "Automated",
    ]
    nouns = [
        "Sensor Array",
        "Thermal Container",
        "Pallet Wrap",
        "Vacuum Valve",
        "Diagnostic Kit",
        "Battery Pack",
        "Work Jacket",
        "Filter Cartridge",
        "Conveyor Belt",
        "Label Dispenser",
        "Freight Lock",
        "Pressure Gauge",
    ]
    # Deliberate duplicate names across distinct SKUs and suppliers
    duplicate_names = {
        3: "Thermal Shipping Label Roll",
        4: "Thermal Shipping Label Roll",
        9: "Insulated Pallet Liner",
        10: "Insulated Pallet Liner",
        15: "Handheld Barcode Scanner",
        16: "Handheld Barcode Scanner",
        21: "Reinforced Corrugated Carton",
        22: "Reinforced Corrugated Carton",
    }

    # Exclude supplier #18 (SUP-018) so there is also a supplier with 0 products/POs
    active_suppliers = suppliers[:-1]
    products: list[Product] = []

    for idx in range(1, 73):
        sku = f"SKU-{1000 + idx}"
        if idx in duplicate_names:
            pname = duplicate_names[idx]
        else:
            adj = adjectives[(idx * 5) % len(adjectives)]
            noun = nouns[(idx * 7) % len(nouns)]
            pname = f"{adj} {noun} {idx:02d}"

        category = categories[(idx - 1) % len(categories)]
        sup = active_suppliers[(idx - 1) % len(active_suppliers)]
        if idx in (1, 2):
            unit_cost = Decimal("92.50")
            unit_price = Decimal("149.99")
        elif idx in (3, 4):
            unit_cost = Decimal("18.00")
            unit_price = Decimal("34.50")
        else:
            unit_cost = _money(rng.uniform(12.0, 420.0))
            unit_price = _money(float(unit_cost) * rng.uniform(1.25, 1.85))

        is_cold = category in ("Medical", "Food & Beverage") and idx % 2 == 1
        hazard = (
            rng.choice(["Class 3 Flammable", "Class 8 Corrosive", "Class 9 Lithium"])
            if category in ("Electronics", "Industrial") and idx % 5 == 0
            else None
        )
        discontinued = (
            REFERENCE_DATE - timedelta(days=rng.randint(30, 240))
            if idx in (28, 49, 64)
            else None
        )

        products.append(
            Product(
                sku=sku,
                product_name=pname,
                category=category,
                primary_supplier_id=sup.supplier_id,
                unit_cost=unit_cost,
                unit_price=unit_price,
                weight_kg=_weight(rng.uniform(0.25, 42.0)),
                is_cold_chain=is_cold,
                hazard_class=hazard,
                reorder_level=rng.choice([25, 50, 75, 100, 150]),
                discontinued_date=discontinued,
            )
        )
    return products


def _build_customers(fake: Faker, rng: random.Random) -> list[Customer]:
    segments = ["Enterprise", "SMB", "Retail", "Government"]
    tiers = ["Tier 1", "Tier 2", "Tier 3"]
    cities = [
        ("New York", "NY", "US"),
        ("Austin", "TX", "US"),
        ("Seattle", "WA", "US"),
        ("Boston", "MA", "US"),
        ("Denver", "CO", "US"),
        ("Chicago", "IL", "US"),
        ("Miami", "FL", "US"),
        ("Toronto", "ON", "CA"),
        ("Vancouver", "BC", "CA"),
        ("Phoenix", "AZ", "US"),
    ]
    customers: list[Customer] = []
    for i in range(1, 121):
        city, region, cc = cities[(i - 1) % len(cities)]
        days_ago = rng.randint(60, 900)
        created = REFERENCE_DT - timedelta(days=days_ago, hours=rng.randint(0, 23))
        customers.append(
            Customer(
                account_code=f"ACCT-{i:04d}",
                company_name=f"{fake.company()} #{i:03d}" if i > 80 else fake.company(),
                segment=segments[(i - 1) % len(segments)],
                credit_tier=tiers[(i - 1) % len(tiers)],
                contact_name=fake.name(),
                email=f"logistics.contact+{i:04d}@customer-example.com",
                phone=None if i % 7 == 0 else fake.numerify("+1-555-###-####"),
                tax_id=None if i % 4 == 0 else f"TAX-{cc}-{100000 + i}",
                shipping_city=city,
                shipping_region=region,
                country_code=cc,
                created_at=created,
            )
        )
    return customers


def _build_vehicles_and_drivers(
    fake: Faker, rng: random.Random, warehouses: list[Warehouse]
) -> tuple[list[Vehicle], list[Driver]]:
    active_warehouses = [w for w in warehouses if w.warehouse_code != "WH-010"]
    v_types = ["Semi-Truck", "Box Truck", "Refrigerated Van", "Cargo Van"]
    payloads = {
        "Semi-Truck": Decimal("18500.00"),
        "Box Truck": Decimal("6800.00"),
        "Refrigerated Van": Decimal("4200.00"),
        "Cargo Van": Decimal("2100.00"),
    }

    vehicles: list[Vehicle] = []
    for i in range(1, 29):
        vtype = v_types[(i - 1) % len(v_types)]
        # Keep WH-010 without vehicles and leave 3 vehicles unassigned/pooled (NULL warehouse)
        home_wh = None if i >= 26 else active_warehouses[(i - 1) % 8]
        status = "retired" if i == 25 else ("maintenance" if i in (22, 23) else "active")
        in_service = date(2020, 1, 15) + timedelta(days=i * 47)
        retired = REFERENCE_DATE - timedelta(days=45) if status == "retired" else None
        vehicles.append(
            Vehicle(
                plate_number=f"LOG-{1000 + i}",
                vin=f"1FTBW2CM{i:09d}",
                vehicle_type=vtype,
                home_warehouse_id=home_wh.warehouse_id if home_wh else None,
                max_payload_kg=payloads[vtype],
                status=status,
                in_service_date=in_service,
                retired_date=retired,
            )
        )
    return vehicles, []


def _populate_drivers(
    fake: Faker, rng: random.Random, warehouses: list[Warehouse], vehicles: list[Vehicle]
) -> list[Driver]:
    active_warehouses = [w for w in warehouses if w.warehouse_code != "WH-010"]
    drivers: list[Driver] = []
    for i in range(1, 35):
        # Assign 1:1 primary vehicle for the first 24 active vehicles
        primary_v = vehicles[i - 1].vehicle_id if i <= 24 else None
        emp_status = "terminated" if i in (33, 34) else ("on_leave" if i in (31, 32) else "active")
        hire_date = date(2019, 5, 1) + timedelta(days=i * 52)
        term_date = REFERENCE_DATE - timedelta(days=20 * (i - 32)) if emp_status == "terminated" else None
        lic_class = None if i == 30 else ("CDL-A" if i % 3 == 1 else ("CDL-B" if i % 3 == 2 else "Standard"))
        phone = None if i % 9 == 0 else fake.numerify("+1-555-7##-####")
        drivers.append(
            Driver(
                employee_code=f"DRV-{i:03d}",
                full_name=fake.name(),
                license_number=f"DL-{900000 + i}",
                license_class=lic_class,
                home_warehouse_id=active_warehouses[(i - 1) % 8].warehouse_id,
                primary_vehicle_id=primary_v,
                phone=phone,
                hire_date=hire_date,
                termination_date=term_date,
                employment_status=emp_status,
            )
        )
    return drivers


def generate_logistics_data(
    database_url: str | None = None,
    *,
    seed: int = DEFAULT_SEED,
    force_reset: bool = False,
) -> dict[str, int]:
    """Create schema if needed and populate deterministic logistics test records."""

    rng = random.Random(seed)
    fake = Faker()
    fake.seed_instance(seed)

    engine = init_logistics_schema(database_url)
    SessionFactory = sessionmaker(bind=engine)

    try:
        with SessionFactory() as session:
            existing_count = session.scalar(select(func.count()).select_from(Warehouse)) or 0
            if existing_count > 0:
                if not force_reset:
                    return collect_table_counts(session)
                for table in reversed(LogisticsBase.metadata.sorted_tables):
                    session.execute(table.delete())
                session.commit()

            warehouses = _build_warehouses()
            session.add_all(warehouses)
            session.flush()

            suppliers = _build_suppliers(fake, rng)
            session.add_all(suppliers)
            session.flush()

            products = _build_products(rng, suppliers)
            session.add_all(products)
            session.flush()

            customers = _build_customers(fake, rng)
            session.add_all(customers)
            session.flush()

            vehicles, _ = _build_vehicles_and_drivers(fake, rng, warehouses)
            session.add_all(vehicles)
            session.flush()

            drivers = _populate_drivers(fake, rng, warehouses, vehicles)
            session.add_all(drivers)
            session.flush()

            # Active warehouses WH-001..WH-008 + low-activity WH-009 (exclude WH-010 completely)
            primary_warehouses = warehouses[:8]
            low_wh = warehouses[8]
            # Products 0..65 may ship; 66..69 stocked but never shipped; 70..71 never ordered/shipped
            po_eligible_products = products[:70]
            shippable_products = products[:66]

            # Track exact available inventory per (warehouse_id, product_id)
            stock_balance: dict[tuple[int, int], int] = defaultdict(int)
            purchase_orders: list[PurchaseOrder] = []
            inventory_txs: list[InventoryTransaction] = []

            # Pre-seed generous received POs across WH-001..WH-008 for all 70 PO-eligible products
            # plus extra POs to reach 165 rows cleanly.
            po_seq = 1
            for wh in primary_warehouses:
                for p in po_eligible_products:
                    if wh.warehouse_id == warehouses[0].warehouse_id or (p.product_id + wh.warehouse_id) % 2 == 0:
                        qty = 140 if p.product_id % 5 != 0 else 220
                        order_dt = date(2025, 1, 10) + timedelta(days=(po_seq * 3) % 450)
                        exp_dt = order_dt + timedelta(days=7)
                        rec_dt = exp_dt + timedelta(days=rng.choice([-1, 0, 2]))
                        u_cost = Decimal("50.00") if po_seq in (1, 2) else p.unit_cost
                        t_cost = _money(u_cost * qty)
                        if po_seq in (1, 2):
                            qty = 100
                            t_cost = Decimal("5000.00")
                        po = PurchaseOrder(
                            po_number=f"PO-2025-{po_seq:04d}",
                            supplier_id=p.primary_supplier_id,
                            warehouse_id=wh.warehouse_id,
                            product_id=p.product_id,
                            ordered_qty=qty,
                            unit_cost=u_cost,
                            total_cost=t_cost,
                            order_date=order_dt,
                            expected_date=exp_dt,
                            received_date=rec_dt,
                            status="received",
                        )
                        purchase_orders.append(po)
                        po_seq += 1

            # Add 3 explicit received POs for low-activity WH-009, plus non-received statuses
            for low_idx in range(3):
                p = shippable_products[low_idx * 5]
                order_dt = REFERENCE_DATE - timedelta(days=45 - low_idx * 10)
                exp_dt = order_dt + timedelta(days=6)
                rec_dt = exp_dt
                qty = 40
                purchase_orders.append(
                    PurchaseOrder(
                        po_number=f"PO-2026-{po_seq:04d}",
                        supplier_id=p.primary_supplier_id,
                        warehouse_id=low_wh.warehouse_id,
                        product_id=p.product_id,
                        ordered_qty=qty,
                        unit_cost=p.unit_cost,
                        total_cost=_money(p.unit_cost * qty),
                        order_date=order_dt,
                        expected_date=exp_dt,
                        received_date=rec_dt,
                        status="received",
                    )
                )
                po_seq += 1

            while len(purchase_orders) < 350:
                wh = primary_warehouses[po_seq % len(primary_warehouses)]
                p = po_eligible_products[po_seq % len(po_eligible_products)]
                status = (
                    "received"
                    if po_seq % 5 not in (2, 3, 4)
                    else rng.choice(["approved", "submitted", "cancelled", "draft"])
                )
                qty = rng.choice([60, 80, 120, 160])
                order_dt = REFERENCE_DATE - timedelta(days=rng.randint(15, 360))
                exp_dt = order_dt + timedelta(days=rng.randint(5, 14))
                rec_dt = (
                    exp_dt + timedelta(days=rng.choice([-1, 0, 1, 3]))
                    if status == "received"
                    else None
                )
                purchase_orders.append(
                    PurchaseOrder(
                        po_number=f"PO-2026-{po_seq:04d}",
                        supplier_id=p.primary_supplier_id,
                        warehouse_id=wh.warehouse_id,
                        product_id=p.product_id,
                        ordered_qty=qty,
                        unit_cost=p.unit_cost,
                        total_cost=_money(p.unit_cost * qty),
                        order_date=order_dt,
                        expected_date=exp_dt,
                        received_date=rec_dt,
                        status=status,
                    )
                )
                po_seq += 1

            session.add_all(purchase_orders)
            session.flush()

            # Create inbound inventory transactions for all received POs
            for po in purchase_orders:
                if po.status == "received" and po.received_date is not None:
                    stock_balance[(po.warehouse_id, po.product_id)] += po.ordered_qty
                    inventory_txs.append(
                        InventoryTransaction(
                            warehouse_id=po.warehouse_id,
                            product_id=po.product_id,
                            purchase_order_id=po.purchase_order_id,
                            shipment_id=None,
                            tx_type="inbound_po",
                            quantity_delta=po.ordered_qty,
                            unit_valuation=po.unit_cost,
                            tx_timestamp=datetime(
                                po.received_date.year,
                                po.received_date.month,
                                po.received_date.day,
                                9,
                                30,
                                tzinfo=timezone.utc,
                            ),
                            reference_note=f"Received {po.po_number}",
                        )
                    )

            # Build 280 deterministic shipments with explicit customer/driver ties,
            # late deliveries, no-event shipments, and 0 shipments in WH-010.
            # Customers 0..111 receive shipments; customers 112..119 have 0 shipments.
            # Reserve customer 0 & customer 1 for exact tie: 6 delivered shipments each, total freight = 900.00 each!
            # Reserve driver 0 & driver 1 for exact tie: 12 delivered shipments each!
            shipments: list[Shipment] = []
            eligible_drivers = [d for d in drivers if d.employment_status == "active"]
            eligible_vehicles = [v for v in vehicles if v.status == "active"]

            total_shipments = 280
            for s_idx in range(1, total_shipments + 1):
                if s_idx <= 6:
                    cust = customers[0]
                    wh = primary_warehouses[0]
                    drv = eligible_drivers[0]
                    veh = eligible_vehicles[0]
                    status = "delivered"
                    freight = Decimal("150.00")
                    late = s_idx in (2, 5)
                    no_events = False
                elif s_idx <= 12:
                    cust = customers[1]
                    wh = primary_warehouses[1]
                    drv = eligible_drivers[1]
                    veh = eligible_vehicles[1]
                    status = "delivered"
                    freight = Decimal("150.00")
                    late = s_idx in (8, 11)
                    no_events = False
                elif s_idx <= 18:
                    # Guarantee drv 0 gets 6 more delivered (=12)
                    cust = customers[2 + (s_idx % 10)]
                    wh = primary_warehouses[s_idx % 6]
                    drv = eligible_drivers[0]
                    veh = eligible_vehicles[0]
                    status = "delivered"
                    freight = _money(rng.uniform(85.0, 420.0))
                    late = s_idx % 2 == 0
                    no_events = False
                elif s_idx <= 24:
                    # Guarantee drv 1 gets 6 more delivered (=12)
                    cust = customers[12 + (s_idx % 10)]
                    wh = primary_warehouses[s_idx % 6]
                    drv = eligible_drivers[1]
                    veh = eligible_vehicles[1]
                    status = "delivered"
                    freight = _money(rng.uniform(85.0, 420.0))
                    late = s_idx % 2 == 1
                    no_events = False
                elif s_idx in (275, 276, 277):
                    # 3 shipments for low-activity WH-009
                    cust = customers[25 + (s_idx % 5)]
                    wh = low_wh
                    drv = eligible_drivers[2]
                    veh = eligible_vehicles[2]
                    status = "delivered"
                    freight = Decimal("195.00")
                    late = (s_idx == 276)
                    no_events = False
                else:
                    # Assign customers 2..111 multi-shipment clustering (weighted toward 2..40)
                    c_idx = (s_idx % 45) if s_idx % 3 != 0 else 45 + (s_idx % 67)
                    cust = customers[c_idx]
                    wh = primary_warehouses[s_idx % len(primary_warehouses)]
                    no_events = s_idx in range(245, 269)  # 24 shipments with ZERO delivery events!
                    if no_events:
                        status = "cancelled" if s_idx % 2 == 0 else "pending"
                        drv = None
                        veh = None
                    else:
                        drv = eligible_drivers[2 + ((s_idx - 25) % (len(eligible_drivers) - 2))]
                        veh = (
                            next((v for v in eligible_vehicles if v.vehicle_id == drv.primary_vehicle_id), None)
                            or eligible_vehicles[s_idx % len(eligible_vehicles)]
                        )
                        if s_idx % 10 in (0, 1, 2, 3, 4, 5):
                            status = "delivered"
                        elif s_idx % 10 == 6:
                            status = "delayed"
                        elif s_idx % 10 in (7, 8):
                            status = "in_transit"
                        else:
                            status = "out_for_delivery"
                    freight = Decimal("250.00") if s_idx in (30, 31) else _money(rng.uniform(45.0, 980.0))
                    late = status in ("delivered", "delayed") and (s_idx % 4 == 0)

                order_dt = REFERENCE_DT - timedelta(
                    days=rng.randint(3, 520),
                    hours=rng.randint(1, 18),
                )
                service = (
                    "Same-Day"
                    if s_idx % 9 == 0
                    else ("Express" if s_idx % 4 == 0 else ("Freight" if s_idx % 6 == 0 else "Standard"))
                )
                transit_days = 1 if service == "Same-Day" else (2 if service == "Express" else 5)
                promised = (order_dt + timedelta(days=transit_days)).date()

                if status in ("pending", "cancelled"):
                    dispatched = None
                    actual_del = None
                elif status in ("in_transit", "out_for_delivery", "delayed"):
                    dispatched = order_dt + timedelta(hours=6)
                    actual_del = None
                else:
                    dispatched = order_dt + timedelta(hours=5)
                    delta_days = rng.randint(1, 5) if late else 0
                    deliv_date = promised + timedelta(days=delta_days)
                    actual_del = datetime(
                        deliv_date.year,
                        deliv_date.month,
                        deliv_date.day,
                        rng.randint(9, 17),
                        rng.randint(0, 59),
                        tzinfo=timezone.utc,
                    )

                notes = (
                    None
                    if s_idx % 3 != 0
                    else (
                        "Weather reroute delayed final mile"
                        if late
                        else "Dock appointment verified"
                    )
                )
                shipments.append(
                    Shipment(
                        tracking_number=f"TRK-{order_dt.year}-{s_idx:05d}",
                        customer_id=cust.customer_id,
                        origin_warehouse_id=wh.warehouse_id,
                        vehicle_id=veh.vehicle_id if veh else None,
                        driver_id=drv.driver_id if drv else None,
                        service_level=service,
                        status=status,
                        order_timestamp=order_dt,
                        dispatched_at=dispatched,
                        promised_delivery_date=promised,
                        actual_delivery_at=actual_del,
                        freight_cost=freight,
                        delivery_notes=notes,
                    )
                )

            session.add_all(shipments)
            session.flush()

            # Build shipment_items (1..3 items per shipment => ~540 rows >= 400 min),
            # never shipping products[66..71] and ensuring outbound inventory stays balanced.
            shipment_items: list[ShipmentItem] = []
            eligible_by_wh: dict[int, list[Product]] = {
                w.warehouse_id: [p for p in shippable_products if stock_balance[(w.warehouse_id, p.product_id)] > 10]
                for w in warehouses
            }
            # Fallback list for WH-009 if needed
            for sh_i, sh in enumerate(shipments):
                candidates = eligible_by_wh.get(sh.origin_warehouse_id) or shippable_products[:10]
                item_count = 1 if sh_i >= 274 else (3 if sh_i % 4 == 0 else (2 if sh_i % 2 == 0 else 1))
                picked: list[Product] = []
                start_offset = (sh_i * 5) % len(candidates)
                for k in range(len(candidates)):
                    cand = candidates[(start_offset + k) % len(candidates)]
                    if stock_balance[(sh.origin_warehouse_id, cand.product_id)] >= 8 and cand not in picked:
                        picked.append(cand)
                    if len(picked) >= item_count:
                        break
                if not picked:
                    picked = [candidates[0]]

                for p_idx, prod in enumerate(picked):
                    avail = stock_balance[(sh.origin_warehouse_id, prod.product_id)]
                    max_q = max(1, min(10, avail - 2)) if avail > 2 else 1
                    qty = rng.randint(1, min(6, max_q))
                    disc = None if (sh_i + p_idx) % 2 == 0 else _pct(rng.choice([5.0, 10.0, 12.5]))
                    mult = Decimal("1") - ((disc or Decimal("0")) / Decimal("100"))
                    line_total = _money(prod.unit_price * qty * mult)
                    si = ShipmentItem(
                        shipment_id=sh.shipment_id,
                        product_id=prod.product_id,
                        quantity=qty,
                        unit_price=prod.unit_price,
                        discount_pct=disc,
                        line_total=line_total,
                    )
                    shipment_items.append(si)

                    if sh.status not in ("pending", "cancelled"):
                        stock_balance[(sh.origin_warehouse_id, prod.product_id)] -= qty
                        tx_ts = sh.dispatched_at or sh.order_timestamp
                        inventory_txs.append(
                            InventoryTransaction(
                                warehouse_id=sh.origin_warehouse_id,
                                product_id=prod.product_id,
                                purchase_order_id=None,
                                shipment_id=sh.shipment_id,
                                tx_type="outbound_shipment",
                                quantity_delta=-qty,
                                unit_valuation=prod.unit_cost,
                                tx_timestamp=tx_ts,
                                reference_note=f"Fulfilled {sh.tracking_number}",
                            )
                        )

            session.add_all(shipment_items)
            session.flush()

            # Delivery events (0 events for the ~24 no-event shipments; 3-4 events for others => ~850 rows >= 500)
            delivery_events: list[DeliveryEvent] = []
            wh_city_map = {w.warehouse_id: w.city for w in warehouses}
            cust_city_map = {c.customer_id: c.shipping_city for c in customers}

            for sh_idx, sh in enumerate(shipments):
                if sh.status in ("pending", "cancelled"):
                    continue
                orig_city = wh_city_map[sh.origin_warehouse_id]
                dest_city = cust_city_map[sh.customer_id]
                t0 = sh.order_timestamp + timedelta(minutes=30)
                delivery_events.append(
                    DeliveryEvent(
                        shipment_id=sh.shipment_id,
                        facility_warehouse_id=sh.origin_warehouse_id,
                        event_type="label_created",
                        event_timestamp=t0,
                        location_city=orig_city,
                        carrier_scan_code=f"SCN-{sh.shipment_id:04d}-01",
                        delay_reason=None,
                    )
                )
                t1 = sh.dispatched_at or (t0 + timedelta(hours=4))
                delivery_events.append(
                    DeliveryEvent(
                        shipment_id=sh.shipment_id,
                        facility_warehouse_id=sh.origin_warehouse_id,
                        event_type="picked_up",
                        event_timestamp=t1,
                        location_city=orig_city,
                        carrier_scan_code=f"SCN-{sh.shipment_id:04d}-02",
                        delay_reason=None,
                    )
                )
                hub_wh = primary_warehouses[(sh_idx + 3) % len(primary_warehouses)]
                t2 = t1 + timedelta(hours=10)
                delivery_events.append(
                    DeliveryEvent(
                        shipment_id=sh.shipment_id,
                        facility_warehouse_id=hub_wh.warehouse_id if sh_idx % 4 != 0 else None,
                        event_type="delay_exception" if sh.status == "delayed" else "arrived_hub",
                        event_timestamp=t2,
                        location_city=hub_wh.city,
                        carrier_scan_code=f"SCN-{sh.shipment_id:04d}-03",
                        delay_reason="Severe winter weather corridor" if sh.status == "delayed" else None,
                    )
                )
                if sh.status in ("out_for_delivery", "delivered"):
                    t3 = (sh.actual_delivery_at - timedelta(hours=3)) if sh.actual_delivery_at else (t2 + timedelta(hours=14))
                    delivery_events.append(
                        DeliveryEvent(
                            shipment_id=sh.shipment_id,
                            facility_warehouse_id=None,
                            event_type="out_for_delivery",
                            event_timestamp=t3,
                            location_city=dest_city,
                            carrier_scan_code=f"SCN-{sh.shipment_id:04d}-04",
                            delay_reason=None,
                        )
                    )
                if sh.status == "delivered" and sh.actual_delivery_at is not None:
                    delivery_events.append(
                        DeliveryEvent(
                            shipment_id=sh.shipment_id,
                            facility_warehouse_id=None,
                            event_type="delivered",
                            event_timestamp=sh.actual_delivery_at,
                            location_city=dest_city,
                            carrier_scan_code=f"SCN-{sh.shipment_id:04d}-05",
                            delay_reason=None,
                        )
                    )

            session.add_all(delivery_events)
            session.flush()

            # Build 48 returns on delivered shipment_items (>= 40 minimum)
            sh_map = {s.shipment_id: s for s in shipments}
            delivered_items = [
                si for si in shipment_items if sh_map[si.shipment_id].status == "delivered"
            ]
            prod_map = {p.product_id: p for p in products}
            returns: list[ReturnRecord] = []
            reasons = [
                "damaged_in_transit",
                "wrong_item",
                "defective",
                "late_delivery",
                "customer_remorse",
            ]
            dispositions = ["restocked", "scrapped", "pending_inspection", "vendor_claim"]

            for r_idx in range(48):
                si = delivered_items[(r_idx * 7) % len(delivered_items)]
                sh = sh_map[si.shipment_id]
                ret_qty = 1 if si.quantity == 1 else rng.randint(1, min(2, si.quantity))
                disp = dispositions[r_idx % len(dispositions)]
                req_dt = (sh.actual_delivery_at.date() if sh.actual_delivery_at else sh.promised_delivery_date) + timedelta(
                    days=rng.randint(2, 14)
                )
                restock_ts = (
                    datetime(req_dt.year, req_dt.month, req_dt.day, 14, 0, tzinfo=timezone.utc)
                    + timedelta(days=2)
                    if disp == "restocked"
                    else None
                )
                notes = (
                    None
                    if disp == "pending_inspection"
                    else f"QA checked {disp} disposition for {sh.tracking_number}"
                )
                refund = _money((si.line_total / si.quantity) * ret_qty)
                returns.append(
                    ReturnRecord(
                        rma_number=f"RMA-{req_dt.year}-{r_idx + 1:04d}",
                        shipment_item_id=si.shipment_item_id,
                        customer_id=sh.customer_id,
                        warehouse_id=sh.origin_warehouse_id,
                        return_qty=ret_qty,
                        refund_amount=refund,
                        return_reason=reasons[r_idx % len(reasons)],
                        disposition=disp,
                        requested_date=req_dt,
                        restocked_at=restock_ts,
                        inspection_notes=notes,
                    )
                )
                if disp == "restocked" and restock_ts is not None:
                    stock_balance[(sh.origin_warehouse_id, si.product_id)] += ret_qty
                    inventory_txs.append(
                        InventoryTransaction(
                            warehouse_id=sh.origin_warehouse_id,
                            product_id=si.product_id,
                            purchase_order_id=None,
                            shipment_id=sh.shipment_id,
                            tx_type="return_restock",
                            quantity_delta=ret_qty,
                            unit_valuation=prod_map[si.product_id].unit_cost,
                            tx_timestamp=restock_ts,
                            reference_note=f"Restocked RMA-{req_dt.year}-{r_idx + 1:04d}",
                        )
                    )

            # Add deterministic cycle adjustments & writeoffs (and pad >= 600 inventory txs)
            # Also zero out one stocked (wh, product) pair cleanly to exercise SUM(quantity_delta) = 0!
            zeroed = False
            for (wh_id, prod_id), bal in sorted(stock_balance.items()):
                if len(inventory_txs) >= 720 and zeroed:
                    break
                if not zeroed and bal > 0 and wh_id != warehouses[9].warehouse_id:
                    inventory_txs.append(
                        InventoryTransaction(
                            warehouse_id=wh_id,
                            product_id=prod_id,
                            purchase_order_id=None,
                            shipment_id=None,
                            tx_type="cycle_adjustment",
                            quantity_delta=-bal,
                            unit_valuation=prod_map[prod_id].unit_cost,
                            tx_timestamp=REFERENCE_DT - timedelta(days=5),
                            reference_note="Annual physical reconciliation to zero balance",
                        )
                    )
                    stock_balance[(wh_id, prod_id)] = 0
                    zeroed = True
                elif bal >= 10:
                    delta = -2 if prod_id % 3 == 0 else 4
                    tx_kind = "damaged_writeoff" if delta < 0 else "cycle_adjustment"
                    inventory_txs.append(
                        InventoryTransaction(
                            warehouse_id=wh_id,
                            product_id=prod_id,
                            purchase_order_id=None,
                            shipment_id=None,
                            tx_type=tx_kind,
                            quantity_delta=delta,
                            unit_valuation=prod_map[prod_id].unit_cost,
                            tx_timestamp=REFERENCE_DT - timedelta(days=(wh_id + prod_id) % 30 + 1),
                            reference_note="Cycle count reconciliation",
                        )
                    )
                    stock_balance[(wh_id, prod_id)] += delta

            session.add_all(returns)
            session.add_all(inventory_txs)
            session.commit()
            return collect_table_counts(session)
    finally:
        engine.dispose()


def collect_table_counts(session: Session) -> dict[str, int]:
    """Return exact row counts for all 12 logistics tables."""

    model_map = [
        ("warehouses", Warehouse),
        ("suppliers", Supplier),
        ("products", Product),
        ("customers", Customer),
        ("vehicles", Vehicle),
        ("drivers", Driver),
        ("purchase_orders", PurchaseOrder),
        ("shipments", Shipment),
        ("shipment_items", ShipmentItem),
        ("delivery_events", DeliveryEvent),
        ("inventory_transactions", InventoryTransaction),
        ("returns", ReturnRecord),
    ]
    return {
        name: int(session.scalar(select(func.count()).select_from(model)) or 0)
        for name, model in model_map
    }


def verify_logistics_edge_cases(database_url: str | None = None) -> dict[str, Any]:
    """Verify row minimums and required analytical edge cases on a seeded logistics DB."""

    engine = get_logistics_engine(database_url)
    SessionFactory = sessionmaker(bind=engine)
    try:
        with SessionFactory() as session:
            counts = collect_table_counts(session)

            dup_names = session.execute(
                select(Product.product_name, func.count())
                .group_by(Product.product_name)
                .having(func.count() > 1)
            ).all()

            never_shipped_products = session.scalar(
                select(func.count())
                .select_from(Product)
                .where(Product.product_id.notin_(select(ShipmentItem.product_id)))
            ) or 0

            no_event_shipments = session.scalar(
                select(func.count())
                .select_from(Shipment)
                .where(Shipment.shipment_id.notin_(select(DeliveryEvent.shipment_id)))
            ) or 0

            late_deliveries = session.scalar(
                select(func.count())
                .select_from(Shipment)
                .where(Shipment.actual_delivery_at.is_not(None))
                .where(func.date(Shipment.actual_delivery_at) > Shipment.promised_delivery_date)
            ) or 0

            multi_ship_customers = session.execute(
                select(Shipment.customer_id, func.count())
                .group_by(Shipment.customer_id)
                .having(func.count() > 1)
            ).all()

            multi_item_shipments = session.execute(
                select(ShipmentItem.shipment_id, func.count())
                .group_by(ShipmentItem.shipment_id)
                .having(func.count() > 1)
            ).all()

            empty_warehouses = session.scalar(
                select(func.count())
                .select_from(Warehouse)
                .where(Warehouse.warehouse_id.notin_(select(Shipment.origin_warehouse_id)))
            ) or 0

            null_driver_shipments = session.scalar(
                select(func.count())
                .select_from(Shipment)
                .where(Shipment.driver_id.is_(None))
            ) or 0

            zero_net_stock_pairs = session.execute(
                select(
                    InventoryTransaction.warehouse_id,
                    InventoryTransaction.product_id,
                    func.sum(InventoryTransaction.quantity_delta),
                )
                .group_by(
                    InventoryTransaction.warehouse_id,
                    InventoryTransaction.product_id,
                )
                .having(func.sum(InventoryTransaction.quantity_delta) == 0)
            ).all()

            tied_driver_counts = session.execute(
                select(Shipment.driver_id, func.count().label("delivered_cnt"))
                .where(Shipment.status == "delivered")
                .where(Shipment.driver_id.is_not(None))
                .group_by(Shipment.driver_id)
            ).all()
            freq_counts: dict[int, int] = defaultdict(int)
            for _, cnt in tied_driver_counts:
                freq_counts[int(cnt)] += 1
            has_driver_ties = any(c > 1 for c in freq_counts.values())

            return {
                "counts": counts,
                "edge_cases": {
                    "duplicate_product_name_groups": len(dup_names),
                    "never_shipped_products": int(never_shipped_products),
                    "shipments_without_delivery_events": int(no_event_shipments),
                    "late_deliveries": int(late_deliveries),
                    "multi_shipment_customers": len(multi_ship_customers),
                    "multi_item_shipments": len(multi_item_shipments),
                    "empty_warehouses": int(empty_warehouses),
                    "null_driver_shipments": int(null_driver_shipments),
                    "zero_net_inventory_pairs": len(zero_net_stock_pairs),
                    "tied_driver_delivery_ranks": has_driver_ties,
                },
            }
    finally:
        engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed deterministic M4 logistics data.")
    parser.add_argument("--db-url", default=None, help="Target SQLAlchemy database URL")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--force-reset", action="store_true")
    args = parser.parse_args()

    counts = generate_logistics_data(
        args.db_url, seed=args.seed, force_reset=args.force_reset
    )
    summary = verify_logistics_edge_cases(args.db_url)
    print("Counts:", counts)
    print("Edge cases:", summary["edge_cases"])


if __name__ == "__main__":
    main()
