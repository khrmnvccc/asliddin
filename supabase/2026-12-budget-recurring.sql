-- Applied 2026-12-01: monthly budget alerts and regular payment reminders share the delivery log.
alter table public.debt_reminder_deliveries
  drop constraint if exists debt_reminder_deliveries_reminder_type_check;
alter table public.debt_reminder_deliveries
  add constraint debt_reminder_deliveries_reminder_type_check
  check (reminder_type ~ '^(before_3_days|before_1_day|due_today|overdue_[0-9]{1,4}|sub_[0-9]_days|budget_(80|100)|rec_(before|due))$');
