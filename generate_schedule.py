# generate_schedule.py
import xlwt

POINT = "鹤山开放大学第一考点"
SLOTS = ["10:00-11:00", "11:30-12:30", "14:00-15:00", "15:30-16:30"]
MAX_PER_SLOT = 30

# (学号, 姓名, 证件号, 教学点, 科目数)
students = [
    ("23170601450002","李燕强","360722199412204536","鹤山开放大学",3),
    ("24170601450003","文美峰","450821199903133614","鹤山开放大学",3),
    # ... 请在此处补全之前的全部学生数据 ...
    ("26170601400008","徐依娜","429004200601111362","鹤山开放大学",1),
]

headers = ["学号","姓名","证件号","所属教学点",
           "预约考点1","预约时段1","预约考点2","预约时段2",
           "预约考点3","预约时段3","预约考点4","预约时段4"]

rows = []
for idx, (xh, xm, zjh, jxd, n) in enumerate(students):
    start = idx % 4
    row = [xh, xm, zjh, jxd]
    for k in range(4):
        if k < n:
            row += [POINT, SLOTS[(start + k) % 4]]
        else:
            row += ["", ""]
    rows.append(row)

wb = xlwt.Workbook(encoding="utf-8")
ws = wb.add_sheet("Sheet1")
style = xlwt.easyxf("align: vert centre, horiz centre")
header_style = xlwt.easyxf("font: bold on; align: vert centre, horiz centre")

for c, h in enumerate(headers):
    ws.write(0, c, h, header_style)

for r, row in enumerate(rows, start=1):
    for c, v in enumerate(row):
        ws.write(r, c, v, style)

wb.save("导入预考模板(7)_已编排.xls")
print("生成成功！")
