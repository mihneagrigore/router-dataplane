## Tema 1 - PCOM 2026
Grigore Mihnea - Andrei, 321CA

---

### Introducere
In aceasta tema am implementat functionarea unui dataplane pentru un router. In functie de pachetul primit asigura livrarea acestuia catre destinatie prin diferite protocoale.

---

### Procesul de dirijare (Forwarding)

Am realizat procesul de dirijare a pachetelor, dupa cum se poate observa si in imagine:
![Subiect1](./subiect1.png)

Am ales sa trimit prin router0 (r0) pachete de la host0 catre host1. Acest exemplu se putea realiza si pentru alti hosts sau prin alte interfete ale routerului.
Prin argumentul `-c 4` am trimis 4 pachete care se pot observa in interfata Wireshark prin succesiune de Echo Request si Echo Reply.
Ultimele doua intrari din interfata Wireshark ne arata cererea de tip ARP lansata de host0 pentru a gasi interfata MAC a router0.

---

### LPM - eficient


In laborator am implementat LPM liniar, insa acum am optimizat acest algoritm pentru a fi mai eficient. Astfel, am ales sa implementez un trie (dupa cum spune si in cerinta) care prelucreaza bitii.
La start router se va crea un trie gol care va fi populat pe parcurs cu toate prefixele din tabela de rutare.
In functia de cautare a urmatorului hop, de fiecare data cand gasim o ruta noua o vom salva ca fiind cea mai buna, iar la final vom returna adresa cu prefixul identic cel mai lung. Astfel vom gasi ruta optima pe care pachetul trebuie sa o urmeze.
Utilizand operatiile pe biti, reducem complexitatea de la O(n) la O(32), intrucat operatia cea mai costisitoare este iterarea bitilor.

---

### Protocolul ARP


Pentru a directiona corect pachetele, am implementat popularea dinamica a tabelei ARP utilizand o coada pentru pachetele care asteapta ARP-Reply. In laborator aceasta tabela era statica, dar acum ea este populata pe masura ce datele se primesc.

In aceasta poza putem observa comportamentul cand este folosit acest protocol:

![Subiect3](./subiect3.png)

Fiind dat scenariul de la Forwarding, am resetat routerul pentru a nu avea nici o adresa MAC deja scrisa.
Se poate observa ca host0 nu stie adresa MAC catre router0. Pentru a o afla trimite un ARP-Request, iar router0 trimite un ARP-Reply. Acum host0 poate trimite pachetele IPV4 pe ruta primita, fiind dirijate mai departe catre host1. Similar, se intampla si la final, in sens invers. Dupa aceea, pachetul este scos din coada intrucat s-a realizat livrararea sa.

---

### Protocolul ICMP

Am implementat protocul ICMP pentru a trata diferite cazuri, dupa cum este surprins in poza:

![Subiect4](./subiect4.png)

Primul pachet trimis primeste Time to Live Exceeded intrucat a fost trimis cu ttl 1 (cu argument `-t 1`) si este respins.

Al doilea pachet este trimis catre o adresa care nu exista in reteaua noastra si primeste ICMP Destination Unreachable.

Al treilea pachet este trimis chiar catre router0. Acesta recunoaste destinatia (care e chiar adresa ip a router0) si raspunde cu ICMP Echo Reply.