from django.db import models


class CalculationHistory(models.Model):
    field_spec = models.CharField(max_length=100)
    mod_poly = models.CharField(max_length=150, blank=True)
    operand_a = models.CharField(max_length=100)
    operand_b = models.CharField(max_length=100, blank=True)
    operation = models.CharField(max_length=20)
    result_poly = models.CharField(max_length=150)
    result_int = models.IntegerField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.field_spec}: {self.operand_a} {self.operation} {self.operand_b} = {self.result_poly}"
