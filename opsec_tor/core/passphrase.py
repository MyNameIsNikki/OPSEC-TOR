"""Diceware-style passphrase generator with an embedded 512+ word list."""
from __future__ import annotations

import math
import secrets

_RAW_WORDS = """
able acid acre aged agent alive alley alpha amber ample angel anger angle ankle apple
april arena argue armor arrow aside atlas attic audio augur autumn avoid awake award
bacon badge baker balance balcony bamboo banana banner barrel basket batch beacon
beard beast begin being belly below bench berry birch birth bishop bitter blade blame
blank blast blaze bleed blend bless blind blink block blood bloom board boast bonus
boost booth border bosom bound brace braid brain brake brand brass brave bread break
breeze brick bride brief bring brisk broad bronze brook broom brown brush bubble bucket
budget buffalo build bulb bulk bullet bundle bunker burden burst cabin cable cactus
camel camera candle candy canal canon canvas canyon carbon cargo carpet carrot carry
carve castle casual cattle caught cause cavern cedar chain chair chalk champ chance
change chapel charge chase cheer cheese cherry chest chicken chief child chill chime
china choir choose chord chorus cider cigar cinder circle citrus city civil claim clap
clash clasp class clean clear clerk click cliff climb cling cloak clock close cloth cloud
clover clown club clue coach coast cobalt cocoa coffee coin cold collar colony color column
comb come comet comfort comic common compact company compass concert concrete cone confirm
cook cool copper coral cord core corner cost cotton couch cough could council count county
couple courage course court cousin cover crack craft crane crash crate crawl crazy cream
create credit creek creep crest crew cricket crime crimson crisp critic crop cross crowd
crown crude cruel crumb crush crystal cube cubic culture cupboard curious current curtain
curve cushion custom cute cycle dagger daily dairy daisy damage damp dance danger daring
dark dawn dazzle dead deaf deal dear death debate debris decade decent decide deck decorate
deep deer defend degree delay delight deliver demand denim dense dental deny depart depend
deposit depth deputy derive desert design desire desk detail detect device devil diary dice
diesel diet differ digital dignity dilemma dinner direct dirt disc discuss dish dismiss
display distance ditch dive divide dizzy doctor document dodge dolphin domain donate donkey
donor door dorm dose double dove down dozen draft dragon drain drama draw dread dream
dress drift drill drink drive drop drought drown drum duck duel duet duke dull dump dune
dusk dust duty dwarf eager eagle early earn earth ease east easy echo eclipse edge edit
educate effect effort egg eight elbow elder elect elegant element elephant elevator elite
else embark ember embrace emerge emotion empire employ empty enable enact end endless endure
enemy energy enforce engage engine enjoy enlist enough enrich enroll ensure enter entire
entry envelope episode equal equip erase erode error erupt escape essay estate eternal
ethics evening event every evidence evil evoke exact example excess exchange excite exclude
excuse execute exhibit exile exist exit exotic expand expect expert expire explain explore
export expose express extend extra eyebrow fabric facade face fact factor fade fail faint
faith falcon fall false family famous fancy fantasy farm fashion fast father fatigue fault
favor fear feast feather feature federal fee feed feel fellow fence fern ferry festival fetch
fever fiber fiction field fierce fight figure file filter final finance find fine finger
finish fire firm first fiscal fish fist fit five fix flag flame flash flat flavor flee flesh
flight fling float flock flood floor flour flow flower fluid flush flute foam focus fog foil
fold folk follow fond food fool foot force forest forge forget fork form format fort fortune
forum forward fossil foster found fountain fox frame frank fraud free freeze freight frequent
fresh friend fringe frog front frost frown frozen fruit fuel full function funny furnace
furnish future gadget gain galaxy gallery game garage garden garlic garment gasp gate gather
gauge gaze gear gem general genius gentle genuine gesture ghost giant gift giggle giraffe
girl give glad glance glare glass glide glimpse global glove glow glue goal goat goddess gold
good goose gorilla gospel gossip govern gown grab grace grade grain grand grant grape graph
grasp grass grateful grave gravity gray great green greet grid grief grill grin grind grip
groan grocery groom ground group grow growl guard guess guest guide guilt guitar gulf gun
guru gym habit hair half hall hammer hamster hand handle happy harbor hard hazard harsh hatch
hate haul hawk hazard head health heart heavy hedge height hello helmet help herb herd here
hero hidden hide high hill hint hire history hobby hockey hold hole holiday hollow home honey
honor hood hope horizon horn horror horse hospital host hotel hour house hover hub huge human
humble humor hundred hunger hunt hurdle hurry hurt husband hybrid ice icon idea ideal identify
idle idol ignite ignore ill image imagine imitate immune impact import improve impulse inch
include income increase index indicate indoor industry infant inform inherit initial inject
injury ink inner innocent input inquiry insect inside insight inspire install instant instead
insult intend interest into invest invite involve iron island issue item ivory jacket jaguar
jail jam january jar jaw jazz jealous jeans jelly jewel job join joke journey joy judge juice
july jump jungle junior junk just keen keep kernel kettle key kick kid kidney kind king kiss
kit kitchen kite kitten knee knife knock know label labor lace ladder lady lake lamb lamp
land lane language lantern lap large laser last late laugh launch laundry lava law lawn lawyer
layer lazy lead leaf league learn lease least leather leave lecture left leg legal legend
lemon lend length lens leopard lesson letter level liberty library license life lift light
like lily limb lime limit line link lion liquid list listen little live lizard load loan lobby
local lock lodge logic lonely long look loop loose lord lose loss lot loud lounge love low
loyal luck lumber lunar lunch lung luxury lyric machine mad magic magnet maid mail main major
make mammal man manage mango manor manual maple marble march margin marine market marriage
mask mass master match material math matrix matter mature maximum maze meadow meal mean
measure meat medal media medicine medium meet melody melon melt member memory mention menu
mercy merge merit merry mesh message metal method middle midnight milk mill mimic mind mine
mineral minor mint minute miracle mirror misery miss mist mix mobile model modern modest mom
moment money monitor monkey monster month moon moral more morning moss most mother motion
motor mount mouse mouth move movie much mud muffin mug mule multiply muscle museum mushroom
music must mutant mystery myth nail naive name napkin narrow nation native nature navy near
neat neck need needle negative neglect neither nephew nerve nest net neutral never news next
nice niece night noble noise nominee noodle noon normal north nose note nothing notice novel
now nuclear number nurse nut oak oasis obey object oblige obscure observe obtain obvious
occupy ocean october odor off offer office often oil okay old olive olympic omit once one
onion online only open opera opinion oppose option orange orbit orchard order organ orient
origin orphan ostrich other otter ounce outside oval oven over own owner oxygen oyster pace
pack page pair palace palm panda panel panic panther paper parade parent park parrot party
pass patch path patient patrol pattern pause pave payment peace peach peanut pear peasant
pelican pen penalty pencil people pepper perfect permit person pest pet phone photo phrase
physical piano pick picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch
pizza place planet plastic plate play please pledge pluck plug plum plunge poem poet point
polar pole police policy polish polite pollen pond pony pool popular pork port pose position
possible post potato pottery pouch pound poverty powder power practice praise predict prefer
prepare present pretty prevent price pride primary print prison private prize problem process
produce profit program project promise promote proof proper property protect proud prove
provide public pudding pull pulse pumpkin punch pupil puppy purchase pure purple purpose
purse push puzzle pyramid quality quantum quarter queen query quest question quick quiet
quilt quit quiz quote rabbit race rack radar radio raft rage rail rain raise rally ramp ranch
random range rapid rare rate rather raven raw razor reach read ready real reason rebel recall
receive recipe record recover reduce reflect reform refuse region regret regular reject relax
release relief rely remain remark remind remote remove render renew rent repair repeat replace
report require rescue research reserve resist resource respond rest result retire retreat
return reveal review reward rhythm ribbon rice rich ride ridge rifle right rigid ring riot
ripe rise risk ritual rival river road roast robe robin robot rock rocket rod rogue role roll
roof room root rope rose rotate rough round route royal rubber rude rug rule run rural rush
rust sack sacred sad saddle safe sail salad salmon salt sample sand satisfy sauce sausage save
say scale scan scare scatter scene scent scheme school science scissors scope score scout
scrap screen script scroll sea seal search season seat second secret section secure seed seek
seem segment select sell seminar senior sense sentence separate sequence serene series serious
serve session settle seven severe shade shadow shaft shake shall shallow shame shape share
shark sharp shave shed sheep sheet shelf shell shelter shield shift shine ship shirt shock
shoe shoot shop shore short shoulder shout show shrimp shrug shuffle shy sibling sick side
siege sight sign silent silk silly silver similar simple since sing single sink sir sister
situate six size skate sketch ski skill skin skirt skull slab slam sleep sleeve slice slide
slight slim slogan slot slow small smart smile smoke smooth snack snake snap sniff snow soap
soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort
soul sound soup source south space spare spark speak special speed spell spend sphere spice
spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square
squeeze stable stadium staff stage stair stake stamp stand start state stay steak steel
stem step stereo stick still sting stock stomach stone stool story stove strategy street
strike strong struggle student study stuff stumble style subject submit subway success such
sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface
surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swell
swift swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk
tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text
thank that theme there they thin thing think third this thought three thrive throw thumb
thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast today toe
together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch
tornado tortoise toss total touch tough tour toward tower town toy track trade traffic trail
train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip
trophy trouble truck true trumpet trust truth try tube tuition tumble tuna tunnel turkey turn
turtle twelve twenty twice twin twist two type typical ugly umbrella unable uncle under
undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil
update upgrade uphold upon upper upset urban urge usage use used useful usual utility vacant
vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor
venture venue verb verify version vessel veteran viable vibrant victory video view village
vintage violin virtual virus visible vision visit visual vital vivid vocal voice void volcano
volume vote voyage wage wagon wait walk wall walnut want war warm warrior wash wasp waste
water wave wax way wealth weapon wear weather web wedding week weep weigh welcome west wet
whale what wheat wheel when where whip whisper white whole why wide widow width wife wild
will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder
wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow
you young youth zebra zero zone zoo
""".split()

# Deduplicate while preserving order so entropy math matches the real list size.
WORDS: list[str] = list(dict.fromkeys(_RAW_WORDS))
BITS_PER_WORD = math.log2(len(WORDS))


def generate(count: int = 6, separator: str = "-", capitalize: bool = False,
             number: bool = False, symbol: bool = False) -> tuple[str, float]:
    """Return (passphrase, entropy_bits)."""
    if count < 3:
        raise ValueError("use at least 3 words")
    idx = [secrets.randbelow(len(WORDS)) for _ in range(count)]
    words = [WORDS[i] for i in idx]
    bits = count * BITS_PER_WORD
    if capitalize:
        words = [w.capitalize() for w in words]
    if number:
        digits = str(secrets.randbelow(9000) + 1000)
        words.insert(secrets.randbelow(len(words) + 1), digits)
        bits += math.log2(9000)
    if symbol:
        sym = secrets.choice("!@#$%&*?~^+=_-.")
        words.append(sym)
        bits += math.log2(17)
    return separator.join(words), bits


def strength_label(bits: float) -> str:
    if bits < 50:
        return "weak"
    if bits < 70:
        return "fair"
    if bits < 95:
        return "strong"
    return "fortress"
