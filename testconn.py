import pymysql 

connection = pymysql.connect(host='127.0.0.1',port=3306,database='djangotest',user='ayaess',password='djangotest12')
with connection :
    print("Connection successful")

'''import sqlite3

conn = sqlite3.connect("db.sqlite3")
cursor = conn.cursor()

cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
print(cursor.fetchall())'''
