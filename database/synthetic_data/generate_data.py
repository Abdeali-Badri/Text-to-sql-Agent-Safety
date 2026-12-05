# generator_data.py -> Basically generates data using Fake and adds in the database which we created using models.py.

import random
from faker import Faker   # Faker -> It is used to generate fake data but it looks real.
from sqlalchemy.orm import sessionmaker


# WHAT IS session class
# Imagine you're at a supermarket (the DATABASE).
#
#   - Supermarket building        = Engine (the connection/structure)
#   - Shelves with products       = Tables and rows in the database
#   - Your shopping cart          = Session
#
# How it works:
#
#   1. You pick items and put them in your cart.
#      --> In SQLAlchemy: you create Python objects (e.g. User(name="Rahul"))
#          and add them via session.add(user).
#
#   2. The cart holds everything until you're ready.
#      --> The Session "stages" your changes. The database is NOT modified yet.
#
#   3. You can change your mind.
#      --> You can modify objects in the Session, and it REMEMBERS the change.
#
#   4. Checkout = session.commit()
#      --> All changes are saved to the database permanently.
#
#   5. Abandon the cart = session.rollback()
#      --> All changes are discarded. The database stays exactly as it was.
#
#
# WHY USE A SESSION (instead of writing directly to the DB)?
#
#   1. TRANSLATION: The database speaks SQL; Python speaks objects.
#      The Session translates between the two.
#
#   2. GROUPING (Transactions): Multiple changes are bundled together.
#      They either ALL succeed (commit) or ALL fail (rollback).
#      Example: transferring money between two accounts -- you don't want
#      money to vanish if the program crashes halfway through.
#
#   3. AUTO-TRACKING: If you load a user and change their email, the Session
#      automatically knows and generates the UPDATE SQL for you.
#
#   4. PERFORMANCE: Changes can be batched together instead of one query each.

# BOTTOM LINE:
#   A Session is a "shopping cart" for database changes. You collect changes
#   in it, then either COMMIT (save everything) or ROLLBACK (discard everything).
#   `sessionmaker` is simply a factory that hands out pre-configured carts.


from database.synthetic_data.models import (
    Department,
    Employee,
    Salary,
    Customer,
    Order,
    Transaction,
    get_engine,
    init_schema,
)


fake = Faker()
Faker.seed(42)
random.seed(42)


def generate_data(database_url: str | None = None):
    init_schema(database_url)
    engine = get_engine(database_url)
    Session = sessionmaker(bind=engine)  # sessionmaker(bind=engine) -> build the cart making machine and connect it to the supermarket.
    try:
        with Session() as session:  # session = Session() -> get a fresh CART (a live session to do queries)

            # Avoid accidentally duplicating data
            if session.query(Department).count() > 0:
                print("Data already exists. Skipping generation.")
                return

            # 1. Departments
            departments = [
                Department(department_name=name, location=fake.city())
                for name in [
                    "Engineering", "Finance", "HR", "Sales",
                    "Marketing", "Operations", "IT", "Support"
                ]
            ]
            session.add_all(departments)
            session.flush()

            # 2. Employees
            employees = []
            for _ in range(200):
                employees.append(Employee(
                    first_name=fake.first_name(),
                    last_name=fake.last_name(),
                    email=fake.unique.email(),
                    phone=fake.phone_number()[:30],
                    department_id=random.choice(departments).department_id,
                    hire_date=fake.date_between(
                        start_date="-5y", end_date="today"
                    ),
                    job_title=fake.job()
                ))

            session.add_all(employees)
            session.flush()

            # 3. Salaries
            salaries = [
                Salary(
                    employee_id=employee.employee_id,
                    amount=round(random.uniform(30000, 150000), 2),
                    effective_date=fake.date_between(
                        start_date="-2y", end_date="today"
                    )
                )
                for employee in employees
            ]
            session.add_all(salaries)

            # 4. Customers
            customers = [
                Customer(
                    first_name=fake.first_name(),
                    last_name=fake.last_name(),
                    email=fake.unique.email(),
                    phone=fake.phone_number()[:30],
                    city=fake.city(),
                    country=fake.country()
                )
                for _ in range(500)
            ]
            session.add_all(customers)
            session.flush()

            # 5. Orders
            orders = [
                Order(
                    customer_id=random.choice(customers).customer_id,
                    order_date=fake.date_between(
                        start_date="-2y", end_date="today"
                    ),
                    status=random.choice([
                        "pending", "completed", "cancelled", "shipped"
                    ]),
                    total_amount=round(random.uniform(100, 10000), 2)
                )
                for _ in range(1000)
            ]
            session.add_all(orders)
            session.flush()

            # 6. Transactions
            transactions = [
                Transaction(
                    order_id=random.choice(orders).order_id,
                    transaction_date=fake.date_between(
                        start_date="-2y", end_date="today"
                    ),
                    amount=round(random.uniform(100, 10000), 2),
                    payment_method=random.choice([
                        "UPI", "Credit Card", "Debit Card", "Net Banking"
                    ]),
                    status=random.choice([
                        "success", "failed", "pending"
                    ])
                )
                for _ in range(1500)
            ]
            session.add_all(transactions)

            session.commit()

            print("Synthetic data generated successfully!")
            print("Departments:", len(departments))
            print("Employees:", len(employees))
            print("Salaries:", len(salaries))
            print("Customers:", len(customers))
            print("Orders:", len(orders))
            print("Transactions:", len(transactions))
    finally:
        engine.dispose()


if __name__ == "__main__":
    generate_data()
