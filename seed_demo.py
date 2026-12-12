from core import init_databases, add_student
init_databases()
for i in range(1, 9):
    try:
        add_student(f'student{i}', f'DemoPass{i}!')
        print(f'Created student{i} / DemoPass{i}!')
    except Exception as exc:
        print(f'student{i}: {exc}')
