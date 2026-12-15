"""Read-only Delhivery price preview. No booking or wallet mutations."""
import math
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from fastapi import HTTPException


def chargeable_grams(weight, dimensions):
    values = [float(weight)] + [float(dimensions.get(k) or 0) for k in ('length', 'width', 'height')]
    if not all(math.isfinite(v) and v >= 0 for v in values) or values[0] <= 0:
        raise HTTPException(422, 'Enter a valid package weight and dimensions.')
    return math.ceil(max(values[0], values[1] * values[2] * values[3] / 5000) * 1000)


def courier_amount(response):
    row = response[0] if isinstance(response, list) and response else response
    try:
        amount = Decimal(str(row.get('total_amount', row.get('Total_amount'))))
        if not amount.is_finite() or amount <= 0:
            raise ValueError()
        return float(amount.quantize(Decimal('0.01'), rounding=ROUND_HALF_UP))
    except (AttributeError, InvalidOperation, ValueError, TypeError):
        raise HTTPException(502, 'Delhivery could not provide a shipping estimate. Please retry before confirming shipment.')
