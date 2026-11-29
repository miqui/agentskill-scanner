import csv

with open("data/sample.csv", "r") as fh:
    print(next(csv.reader(fh)))
